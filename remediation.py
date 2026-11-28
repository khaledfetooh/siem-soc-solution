"""
Vulnerability remediation — suggested commands and explanations
"""
import re

REMEDIATION_DB = {
    "Firewall Disabled": {
        "title": "Enable Windows Firewall",
        "explanation": "The firewall is disabled — this leaves the host exposed to network attacks.",
        "steps": [
            "Check the current state",
            "Enable the firewall on all profiles",
            "Verify it is enabled",
        ],
        "commands": [
            {"cmd": "netsh advfirewall show allprofiles state", "desc": "Show firewall state"},
            {"cmd": "netsh advfirewall set allprofiles state on", "desc": "Enable firewall"},
            {"cmd": "netsh advfirewall show allprofiles state", "desc": "Confirm it is on"},
        ],
    },
    "Firewall Check Failed": {
        "title": "Firewall Check",
        "explanation": "Could not verify the firewall — run the commands manually.",
        "steps": ["Check the service", "Restart it if needed"],
        "commands": [
            {"cmd": "sc query mpssvc", "desc": "Windows Firewall service status"},
            {"cmd": "netsh advfirewall show allprofiles", "desc": "Firewall details"},
        ],
    },
    "Outdated Windows Version": {
        "title": "Update Windows",
        "explanation": "This Windows version is old and out of security support — upgrade as soon as possible.",
        "steps": ["Check the version", "Look for updates"],
        "commands": [
            {"cmd": "systeminfo | findstr /B /C:\"OS Name\" /C:\"OS Version\"", "desc": "System information"},
            {"cmd": "wmic qfe list brief /format:table", "desc": "Latest installed updates"},
        ],
    },
    "Remote Desktop Enabled": {
        "title": "Secure Remote Desktop",
        "explanation": "RDP is enabled — attackers can try to log in remotely.",
        "steps": ["Check RDP", "Disable or restrict it"],
        "commands": [
            {"cmd": "reg query \"HKLM\\SYSTEM\\CurrentControlSet\\Control\\Terminal Server\" /v fDenyTSConnections", "desc": "RDP status (0=enabled)"},
            {"cmd": "netsh advfirewall firewall show rule name=\"Remote Desktop*\"", "desc": "Firewall rules for RDP"},
            {"cmd": "reg add \"HKLM\\SYSTEM\\CurrentControlSet\\Control\\Terminal Server\" /v fDenyTSConnections /t REG_DWORD /d 1 /f", "desc": "Disable RDP (needs Admin)"},
        ],
    },
}

PORT_REMEDIATION = {
    21: {
        "title": "Close FTP (21)",
        "commands": [
            {"cmd": "netstat -an | findstr :21", "desc": "Who is using port 21"},
            {"cmd": "net stop ftpsvc", "desc": "Stop the FTP service"},
        ],
    },
    23: {
        "title": "Close Telnet (23)",
        "commands": [
            {"cmd": "netstat -an | findstr :23", "desc": "Check Telnet"},
            {"cmd": "sc config tlntsvr start= disabled", "desc": "Disable Telnet"},
        ],
    },
    135: {
        "title": "Restrict RPC (135)",
        "commands": [
            {"cmd": "netstat -an | findstr :135", "desc": "Check RPC"},
            {"cmd": "netsh advfirewall firewall add rule name=\"Block RPC External\" dir=in action=block protocol=tcp localport=135 remoteip=any", "desc": "Block RPC from outside"},
        ],
    },
    139: {
        "title": "Secure NetBIOS (139)",
        "commands": [
            {"cmd": "netstat -an | findstr :139", "desc": "Check NetBIOS"},
        ],
    },
    445: {
        "title": "Secure SMB (445)",
        "commands": [
            {"cmd": "netstat -an | findstr :445", "desc": "Check SMB"},
            {"cmd": "sc query lanmanserver", "desc": "SMB service status"},
            {"cmd": "net stop server", "desc": "Stop file sharing (Admin)"},
        ],
    },
    3389: {
        "title": "Secure RDP (3389)",
        "commands": [
            {"cmd": "netstat -an | findstr :3389", "desc": "Check RDP"},
            {"cmd": "reg add \"HKLM\\SYSTEM\\CurrentControlSet\\Control\\Terminal Server\" /v fDenyTSConnections /t REG_DWORD /d 1 /f", "desc": "Disable RDP"},
        ],
    },
}


def get_remediation_for_vuln(vuln_type, severity="HIGH"):
    """Return remediation info for a vulnerability type"""
    if vuln_type in REMEDIATION_DB:
        data = REMEDIATION_DB[vuln_type].copy()
        data["severity"] = severity
        data["vuln_type"] = vuln_type
        return data

    port_match = re.search(r"Dangerous Port Open:\s*(\d+)", vuln_type)
    if port_match:
        port = int(port_match.group(1))
        if port in PORT_REMEDIATION:
            p = PORT_REMEDIATION[port]
            return {
                "title": p["title"],
                "explanation": f"Port {port} is open and may be exploited in attacks.",
                "steps": ["Check the service", "Close the port if it is not required"],
                "commands": p["commands"],
                "severity": severity,
                "vuln_type": vuln_type,
            }

    return {
        "title": "Manual Remediation",
        "explanation": f"No ready-made command — review: {vuln_type}",
        "steps": ["Analyze the issue", "Apply the appropriate fix"],
        "commands": [
            {"cmd": "systeminfo", "desc": "System information"},
            {"cmd": "netstat -an", "desc": "Open ports"},
        ],
        "severity": severity,
        "vuln_type": vuln_type,
    }


def get_all_remediations(vulnerabilities):
    """Build remediation list from vulnerability objects"""
    results = []
    seen = set()
    for v in vulnerabilities:
        key = v.vuln_type if hasattr(v, 'vuln_type') else v.get('vuln_type')
        sev = v.severity if hasattr(v, 'severity') else v.get('severity', 'HIGH')
        if key in seen:
            continue
        seen.add(key)
        rem = get_remediation_for_vuln(key, sev)
        rem["vuln_id"] = v.id if hasattr(v, 'id') else None
        results.append(rem)
    return results
