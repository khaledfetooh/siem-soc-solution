"""
Security utilities: threat score, port scan detection, GeoIP, alerts
"""
import json
import ipaddress
import urllib.request
import urllib.error
from datetime import datetime, timedelta
from collections import defaultdict

# In-memory port scan tracker (source_ip -> set of dest ports in window)
_port_scan_tracker = defaultdict(lambda: {"ports": set(), "first_seen": None, "count": 0})
PORT_SCAN_THRESHOLD = 8
PORT_SCAN_WINDOW_SECONDS = 60


def is_private_ip(ip_str):
    """Check if IP is private/local"""
    if not ip_str or ip_str in ("Unknown", "?", "-"):
        return True
    try:
        ip = ipaddress.ip_address(ip_str.split(":")[0])
        return ip.is_private or ip.is_loopback or ip.is_link_local
    except ValueError:
        return True


def get_ip_geo(ip_str):
    """Get country/city for external IP via free API"""
    if is_private_ip(ip_str):
        return {"country": "Local", "countryCode": "LO", "city": "Local Network", "isp": "Private"}
    try:
        ip = ip_str.split(":")[0]
        url = f"http://ip-api.com/json/{ip}?fields=status,country,countryCode,city,isp,query"
        req = urllib.request.Request(url, headers={"User-Agent": "SecurityAgent/1.0"})
        with urllib.request.urlopen(req, timeout=3) as resp:
            data = json.loads(resp.read().decode())
            if data.get("status") == "success":
                return {
                    "country": data.get("country", "Unknown"),
                    "countryCode": data.get("countryCode", "??"),
                    "city": data.get("city", ""),
                    "isp": data.get("isp", ""),
                }
    except (urllib.error.URLError, TimeoutError, json.JSONDecodeError, OSError):
        pass
    return {"country": "Unknown", "countryCode": "??", "city": "", "isp": ""}


def calculate_threat_score(high_vulns=0, medium_vulns=0, low_vulns=0,
                           danger_packets=0, medium_packets=0,
                           firewall_off=False, smb_enabled=False,
                           active_alerts=0):
    """Calculate security posture score 0-100 (100 = best)"""
    score = 100
    score -= min(high_vulns * 12, 36)
    score -= min(medium_vulns * 5, 25)
    score -= min(low_vulns * 2, 10)
    score -= min(danger_packets * 2, 20)
    score -= min(medium_packets * 0.5, 10)
    if firewall_off:
        score -= 15
    if smb_enabled:
        score -= 8
    score -= min(active_alerts * 3, 15)
    return max(0, min(100, int(score)))


def threat_level_from_score(score):
    """Return level label and color key"""
    if score >= 80:
        return "Safe", "success", "shield-check"
    if score >= 60:
        return "Good", "info", "shield"
    if score >= 40:
        return "Moderate", "warning", "shield-exclamation"
    if score >= 20:
        return "Danger", "danger", "exclamation-triangle"
    return "Critical", "critical", "x-octagon"


def check_port_scan(source_ip, dest_info):
    """Detect port scan patterns from traffic"""
    global _port_scan_tracker
    if is_private_ip(source_ip):
        return None

    now = datetime.utcnow()
    key = source_ip
    entry = _port_scan_tracker[key]

    if entry["first_seen"] is None:
        entry["first_seen"] = now
    elif (now - entry["first_seen"]).total_seconds() > PORT_SCAN_WINDOW_SECONDS:
        entry["ports"] = set()
        entry["first_seen"] = now
        entry["count"] = 0

    if dest_info and ":" in str(dest_info):
        port = dest_info.split(":")[-1]
        entry["ports"].add(port)
    entry["count"] += 1

    if len(entry["ports"]) >= PORT_SCAN_THRESHOLD:
        ports_list = sorted(entry["ports"], key=lambda x: int(x) if x.isdigit() else 0)
        _port_scan_tracker[key] = {"ports": set(), "first_seen": None, "count": 0}
        return {
            "source_ip": source_ip,
            "ports_scanned": len(ports_list),
            "ports": ports_list[:10],
            "severity": "high",
        }
    return None


def generate_recommendations(scan=None, checks_data=None):
    """Generate security recommendations from scan data"""
    recs = []
    if scan:
        if scan.firewall_status == "OFF":
            recs.append({"icon": "fire", "text": "Enable the Windows Firewall immediately", "priority": "high"})
        if scan.smb_status == "Enabled":
            recs.append({"icon": "share", "text": "Disable SMB or restrict it to the internal network", "priority": "high"})
        if scan.total_vulnerabilities > 0:
            recs.append({"icon": "bug", "text": f"Remediate {scan.total_vulnerabilities} detected vulnerabilities", "priority": "high"})

    if checks_data:
        vuln_scan = checks_data.get("vulnerability_scan", {})
        for rec in vuln_scan.get("recommendations", [])[:5]:
            recs.append({"icon": "lightbulb", "text": rec, "priority": "medium"})

    if not recs:
        recs.append({"icon": "check-circle", "text": "System is in good shape — keep up periodic monitoring", "priority": "low"})
    return recs
