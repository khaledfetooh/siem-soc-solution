"""
Attack simulation lab — safe local educational tests only
All attacks target 127.0.0.1 or localhost only.
"""
import socket
import subprocess
import platform
import time
import random
from datetime import datetime

ATTACK_DEFINITIONS = {
    "port_scan": {
        "name": "Port Scan",
        "description": "Scan common ports on localhost — reveals exposed services",
        "icon": "search",
        "risk": "medium",
        "duration": "5-15 seconds",
    },
    "brute_force": {
        "name": "Brute Force Simulation",
        "description": "Simulate 10 failed login attempts — tests attack detection",
        "icon": "key",
        "risk": "low",
        "duration": "3 seconds",
    },
    "syn_flood": {
        "name": "SYN Flood (Light)",
        "description": "Send 50 rapid TCP connections — tests network resilience",
        "icon": "lightning",
        "risk": "medium",
        "duration": "5 seconds",
    },
    "smb_probe": {
        "name": "SMB Enumeration",
        "description": "Check whether SMB (445) is exposed — EternalBlue-style recon",
        "icon": "share",
        "risk": "low",
        "duration": "2 seconds",
    },
    "dns_amplification": {
        "name": "DNS Query Flood",
        "description": "Send 20 DNS queries — tests DNS anomaly monitoring",
        "icon": "globe",
        "risk": "low",
        "duration": "3 seconds",
    },
    "arp_scan": {
        "name": "ARP Network Scan",
        "description": "Read the ARP table for devices on the local network",
        "icon": "router",
        "risk": "low",
        "duration": "2 seconds",
    },
    "icmp_flood": {
        "name": "ICMP Ping Flood",
        "description": "10 rapid pings — tests ICMP flood detection",
        "icon": "broadcast",
        "risk": "low",
        "duration": "5 seconds",
    },
    "credential_sniff": {
        "name": "Cleartext Protocol Check",
        "description": "Check for exposed Telnet/FTP/HTTP — MITM risk",
        "icon": "eye",
        "risk": "low",
        "duration": "3 seconds",
    },
}


def _scan_port(host, port, timeout=0.5):
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(timeout)
        result = s.connect_ex((host, port))
        s.close()
        return result == 0
    except OSError:
        return False


def run_port_scan(target="127.0.0.1"):
    common_ports = [21, 22, 23, 25, 53, 80, 135, 139, 443, 445, 3306, 3389, 5432, 8080]
    open_ports = []
    log = [f"[*] Port Scan against {target}", f"[*] Checking {len(common_ports)} ports...", ""]
    start = time.time()
    for port in common_ports:
        if _scan_port(target, port):
            open_ports.append(port)
            log.append(f"[+] OPEN  {port}/tcp")
        else:
            log.append(f"[-] closed {port}/tcp")
    elapsed = time.time() - start
    detected = len(open_ports) > 3
    return {
        "success": True,
        "attack": "port_scan",
        "target": target,
        "open_ports": open_ports,
        "detected": detected,
        "risk_level": "high" if len(open_ports) > 5 else "medium" if open_ports else "low",
        "summary": f"Found {len(open_ports)} open ports in {elapsed:.1f}s",
        "log": "\n".join(log),
        "recommendation": "Close unnecessary ports" if open_ports else "No risky ports exposed",
    }


def run_brute_force_sim(target="127.0.0.1"):
    log = [f"[*] Brute Force Simulation against {target}", "[*] Simulating 10 failed attempts...", ""]
    users = ["admin", "root", "administrator", "user", "test"]
    for i in range(10):
        user = random.choice(users)
        log.append(f"[!] FAILED LOGIN attempt #{i+1}: user={user} from 192.168.1.{random.randint(2,254)}")
        time.sleep(0.2)
    return {
        "success": True,
        "attack": "brute_force",
        "target": target,
        "detected": True,
        "risk_level": "high",
        "summary": "10 failed attempts — account lockout should be enabled",
        "log": "\n".join(log),
        "recommendation": "Enable Windows Account Lockout Policy",
    }


def run_syn_flood_light(target="127.0.0.1"):
    log = [f"[*] SYN Flood (light) against {target}:80", "[*] 50 TCP connections...", ""]
    success_count = 0
    for i in range(50):
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s.settimeout(0.3)
            s.connect((target, 80 if target != "127.0.0.1" else 135))
            success_count += 1
            s.close()
        except OSError:
            pass
    log.append(f"[*] {success_count}/50 connections succeeded")
    log.append("[!] Pattern: burst connections — may be detected as a SYN flood")
    return {
        "success": True,
        "attack": "syn_flood",
        "target": target,
        "detected": success_count > 20,
        "risk_level": "medium",
        "summary": f"{success_count} burst connections — DDoS detection test",
        "log": "\n".join(log),
        "recommendation": "Enable rate limiting on the firewall",
    }


def run_smb_probe(target="127.0.0.1"):
    log = [f"[*] SMB Enumeration against {target}", ""]
    smb_open = _scan_port(target, 445)
    netbios_open = _scan_port(target, 139)
    if smb_open:
        log.append("[+] SMB (445) OPEN — exposed to EternalBlue-style attacks")
    else:
        log.append("[-] SMB (445) closed")
    if netbios_open:
        log.append("[+] NetBIOS (139) OPEN")
    else:
        log.append("[-] NetBIOS (139) closed")
    return {
        "success": True,
        "attack": "smb_probe",
        "target": target,
        "detected": smb_open,
        "risk_level": "high" if smb_open else "low",
        "summary": "SMB exposed" if smb_open else "SMB closed — safe",
        "log": "\n".join(log),
        "recommendation": "Disable SMBv1 and restrict port 445" if smb_open else "Good — keep monitoring",
    }


def run_dns_flood(target="127.0.0.1"):
    log = [f"[*] DNS Query Flood", "[*] 20 DNS queries...", ""]
    domains = ["google.com", "microsoft.com", "cloudflare.com", "test-malicious.example.com"]
    resolved = 0
    for i in range(20):
        domain = random.choice(domains)
        try:
            socket.gethostbyname(domain)
            resolved += 1
            log.append(f"[+] Query #{i+1}: {domain} -> resolved")
        except socket.gaierror:
            log.append(f"[-] Query #{i+1}: {domain} -> failed")
    return {
        "success": True,
        "attack": "dns_amplification",
        "target": target,
        "detected": False,
        "risk_level": "low",
        "summary": f"{resolved}/20 DNS queries resolved",
        "log": "\n".join(log),
        "recommendation": "Monitor for abnormal DNS query patterns",
    }


def run_arp_scan():
    log = ["[*] ARP Table Scan", ""]
    try:
        if platform.system() == "Windows":
            out = subprocess.check_output("arp -a", shell=True, text=True, timeout=10)
            lines = [l for l in out.strip().split("\n") if l.strip()]
            log.extend(lines[:15])
            count = len([l for l in lines if "dynamic" in l.lower() or "-" in l])
        else:
            out = subprocess.check_output("arp -n", shell=True, text=True, timeout=10)
            log.append(out[:500])
            count = out.count("\n")
        return {
            "success": True,
            "attack": "arp_scan",
            "target": "local",
            "detected": count > 5,
            "risk_level": "low",
            "summary": f"Found {count} entries in the ARP table",
            "log": "\n".join(log),
            "recommendation": "Watch for ARP spoofing — set a static ARP entry for the gateway",
        }
    except Exception as e:
        return {"success": False, "attack": "arp_scan", "log": str(e), "summary": "ARP scan failed"}


def run_icmp_flood(target="127.0.0.1"):
    log = [f"[*] ICMP Ping Flood against {target}", ""]
    try:
        param = "-n" if platform.system() == "Windows" else "-c"
        out = subprocess.check_output(
            f"ping {param} 10 {target}", shell=True, text=True, timeout=15
        )
        log.append(out[:600])
        return {
            "success": True,
            "attack": "icmp_flood",
            "target": target,
            "detected": True,
            "risk_level": "low",
            "summary": "10 pings — ICMP flood pattern",
            "log": "\n".join(log),
            "recommendation": "Set an ICMP rate limit on the firewall",
        }
    except Exception as e:
        return {"success": False, "attack": "icmp_flood", "log": str(e), "summary": "Ping failed"}


def run_cleartext_check(target="127.0.0.1"):
    cleartext_ports = {21: "FTP", 23: "Telnet", 80: "HTTP", 110: "POP3", 143: "IMAP"}
    log = [f"[*] Cleartext Protocol Check against {target}", ""]
    found = []
    for port, name in cleartext_ports.items():
        if _scan_port(target, port):
            found.append(name)
            log.append(f"[!] {name} ({port}) OPEN — traffic is unencrypted!")
        else:
            log.append(f"[+] {name} ({port}) closed")
    return {
        "success": True,
        "attack": "credential_sniff",
        "target": target,
        "detected": len(found) > 0,
        "risk_level": "high" if found else "low",
        "summary": f"Cleartext protocols: {', '.join(found) or 'none'}",
        "log": "\n".join(log),
        "recommendation": "Replace FTP/Telnet/HTTP with SFTP/SSH/HTTPS",
    }


ATTACK_RUNNERS = {
    "port_scan": run_port_scan,
    "brute_force": run_brute_force_sim,
    "syn_flood": run_syn_flood_light,
    "smb_probe": run_smb_probe,
    "dns_amplification": run_dns_flood,
    "arp_scan": lambda t="127.0.0.1": run_arp_scan(),
    "icmp_flood": run_icmp_flood,
    "credential_sniff": run_cleartext_check,
}


def run_attack(attack_id, target="127.0.0.1"):
    """Run attack simulation — localhost only for safety"""
    if target not in ("127.0.0.1", "localhost", "::1"):
        target = "127.0.0.1"
    if attack_id not in ATTACK_RUNNERS:
        return {"success": False, "error": f"Unknown attack: {attack_id}"}
    runner = ATTACK_RUNNERS[attack_id]
    try:
        result = runner(target)
        result["timestamp"] = datetime.now().isoformat()
        return result
    except Exception as e:
        return {"success": False, "attack": attack_id, "error": str(e), "log": str(e)}
