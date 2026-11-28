"""IP whitelist/blacklist and optional firewall enforcement.

Safety: by default enforcement is a DRY RUN (the rule is recorded in the database and shown in the UI,
but no firewall command is run). Set BLOCK_ENFORCE=1 and run with admin/root rights to really block
(iptables on Linux, netsh advfirewall on Windows). Whitelisted, loopback and the host's own IPs are never blocked.
"""
import ipaddress
import os
import platform
import socket
import subprocess

from database import db
from sentinel.models import IPRule


def enforce_enabled():
    return os.getenv("BLOCK_ENFORCE", "0") == "1"


def auto_block_enabled():
    return os.getenv("AUTO_BLOCK", "1") == "1"


def own_ips():
    ips = {"127.0.0.1", "::1"}
    try:
        ips.add(socket.gethostbyname(socket.gethostname()))
    except Exception:
        pass
    try:
        import psutil
        for addrs in psutil.net_if_addrs().values():
            for a in addrs:
                if a.family == socket.AF_INET:
                    ips.add(a.address)
    except Exception:
        pass
    return ips


def validate(ip):
    ip = (ip or "").strip().split(":")[0] if ip.count(":") == 1 else (ip or "").strip()
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return None, "Invalid IP address"
    if a.is_loopback or a.is_unspecified or a.is_multicast:
        return None, "Refusing to use loopback/multicast/unspecified address"
    return str(a), None


def is_whitelisted(ip):
    return IPRule.query.filter_by(ip=ip, kind="white", active=True).first() is not None


def is_blocked(ip):
    return IPRule.query.filter_by(ip=ip, kind="black", active=True).first() is not None


def _run(cmd):
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=10)
        return r.returncode == 0, (r.stdout + r.stderr).strip()[:200]
    except Exception as e:
        return False, str(e)[:200]


def firewall(ip, block=True):
    """Apply/remove an OS firewall rule. Returns (ok, message)."""
    if not enforce_enabled():
        return True, "dry-run (BLOCK_ENFORCE=0): recorded only, no firewall rule applied"
    system = platform.system()
    if system == "Windows":
        name = f"Sentinel-Block-{ip}"
        if block:
            return _run(["netsh", "advfirewall", "firewall", "add", "rule", f"name={name}", "dir=in",
                         "action=block", f"remoteip={ip}"])
        return _run(["netsh", "advfirewall", "firewall", "delete", "rule", f"name={name}"])
    if system == "Linux":
        return _run(["iptables", "-I" if block else "-D", "INPUT", "-s", ip, "-j", "DROP"])
    return False, f"Enforcement not supported on {system}"


def add_rule(ip, kind, reason="", source="manual", user=None):
    ip, err = validate(ip)
    if err:
        return None, err
    existing = IPRule.query.filter_by(ip=ip, kind=kind, active=True).first()
    if existing:
        return existing, "already listed"
    if kind == "black":
        if ip in own_ips():
            return None, "Refusing to block this machine's own address"
        if is_whitelisted(ip):
            return None, "IP is whitelisted. Remove it from the whitelist first"
        ok, msg = firewall(ip, True)
        rule = IPRule(ip=ip, kind="black", reason=reason, source=source, created_by=user,
                      enforcement=("OK: " if ok else "FAILED: ") + msg)
    else:
        # whitelisting lifts any active block
        for r in IPRule.query.filter_by(ip=ip, kind="black", active=True):
            firewall(ip, False)
            r.active = False
        rule = IPRule(ip=ip, kind="white", reason=reason, source=source, created_by=user)
    db.session.add(rule)
    db.session.commit()
    return rule, None


def remove_rule(rule_id):
    r = IPRule.query.get(rule_id)
    if not r:
        return False
    if r.kind == "black" and r.active:
        firewall(r.ip, False)
    r.active = False
    db.session.commit()
    return True
