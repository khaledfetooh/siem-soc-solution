"""
Rule-based attack detectors using sliding time windows.

Input is a normalised event dict:
  {ts, src, dst, sport, dport, proto, flags, length, arp_op, arp_hwsrc, arp_psrc}
`proto` is one of TCP/UDP/ICMP/ARP/OTHER. `flags` is a TCP flag string like "S", "SA", "A", "R".
Each detector keeps deques of timestamps per key and drops entries older than its window,
so memory stays bounded and detection reflects *recent* behaviour only.
"""
import os
import threading
import time
from collections import defaultdict, deque

AUTH_PORTS = {21: "FTP", 22: "SSH", 23: "Telnet", 445: "SMB", 3389: "RDP", 5900: "VNC", 3306: "MySQL", 1433: "MSSQL"}


def _env_int(name, default):
    try:
        return int(os.getenv(name, default))
    except ValueError:
        return default


DEFAULT_THRESHOLDS = {
    "port_scan_ports":   _env_int("DET_PORTSCAN_PORTS", 15),    # distinct dst ports ...
    "port_scan_window":  _env_int("DET_PORTSCAN_WINDOW", 10),   # ... within N seconds
    "syn_flood_count":   _env_int("DET_SYNFLOOD_COUNT", 100),   # half-open SYNs to one host ...
    "syn_flood_window":  _env_int("DET_SYNFLOOD_WINDOW", 5),
    "ddos_packets":      _env_int("DET_DDOS_PACKETS", 300),     # packets to one host ...
    "ddos_sources":      _env_int("DET_DDOS_SOURCES", 10),      # ... from at least N sources
    "ddos_window":       _env_int("DET_DDOS_WINDOW", 10),
    "brute_attempts":    _env_int("DET_BRUTE_ATTEMPTS", 10),    # new connections to an auth port ...
    "brute_window":      _env_int("DET_BRUTE_WINDOW", 30),
    "arp_reply_count":   _env_int("DET_ARP_REPLIES", 10),       # unsolicited ARP replies ...
    "arp_window":        _env_int("DET_ARP_WINDOW", 10),
    "beacon_min_count":  _env_int("DET_BEACON_COUNT", 8),      # callbacks needed to judge regularity
    "beacon_max_cv":     float(os.getenv("DET_BEACON_CV", "0.30")),  # std/mean of intervals (jitter tolerance)
    "cooldown":          _env_int("DET_COOLDOWN", 60),          # per (type, key) re-alert delay
}


class DetectionEngine:
    def __init__(self, thresholds=None, clock=None):
        self.t = dict(DEFAULT_THRESHOLDS)
        if thresholds:
            self.t.update(thresholds)
        self.clock = clock  # None => use event timestamps
        self._lock = threading.Lock()
        self.reset()

    def reset(self):
        self.ports = defaultdict(deque)       # (src,dst) -> deque[(ts, dport)]
        self.syns = defaultdict(deque)        # dst -> deque[(ts, src)]
        self.flood = defaultdict(deque)       # dst -> deque[(ts, src)]
        self.auth = defaultdict(deque)        # (src,dst,dport) -> deque[ts]
        self.beacons = defaultdict(deque)     # (src,dst,dport,proto) -> deque[connection start ts]
        self.arp_table = {}                   # ip -> mac
        self.arp_replies = defaultdict(deque)  # mac -> deque[ts]
        self.last_alert = {}
        self.counters = defaultdict(int)

    # ------------------------------------------------------------------
    def _trim(self, dq, now, window):
        while dq and (dq[0][0] if isinstance(dq[0], tuple) else dq[0]) < now - window:
            dq.popleft()

    def _fire(self, now, kind, key, severity, title, desc, src_ip, extra=None):
        last = self.last_alert.get((kind, key))
        if last is not None and now - last < (600 if kind == "c2_beacon" else self.t["cooldown"]):
            return None
        self.last_alert[(kind, key)] = now
        self.counters[kind] += 1
        return {"alert_type": kind, "severity": severity, "title": title,
                "description": desc, "source_ip": src_ip, "extra": extra or {}}

    # ------------------------------------------------------------------
    def process(self, ev):
        """Process one event, returning a list of alert dicts (possibly empty)."""
        with self._lock:
            return self._process(ev)

    def _process(self, ev):
        now = ev.get("ts") or time.time()
        proto = ev.get("proto", "OTHER")
        src, dst = ev.get("src"), ev.get("dst")
        dport = ev.get("dport")
        flags = ev.get("flags") or ""
        out = []

        if proto == "ARP":
            out += self._arp(now, ev)
            return [a for a in out if a]

        if not src or not dst:
            return []

        # --- DDoS: many packets to one host from many sources -----------------
        dq = self.flood[dst]
        dq.append((now, src))
        self._trim(dq, now, self.t["ddos_window"])
        if len(dq) >= self.t["ddos_packets"]:
            srcs = {s for _, s in dq}
            if len(srcs) >= self.t["ddos_sources"]:
                out.append(self._fire(now, "ddos", dst, "critical",
                    f"DDoS suspected against {dst}",
                    f"{len(dq)} packets from {len(srcs)} distinct sources in {self.t['ddos_window']}s",
                    src, {"target": dst, "sources": len(srcs), "packets": len(dq)}))

        out.append(self._beacon(now, ev, flags))

        if proto == "TCP":
            is_syn = "S" in flags and "A" not in flags
            if is_syn:
                # --- SYN flood: many SYNs, to one host ---------------------------
                sq = self.syns[dst]
                sq.append((now, src))
                self._trim(sq, now, self.t["syn_flood_window"])
                if len(sq) >= self.t["syn_flood_count"]:
                    srcs = {s for _, s in sq}
                    top = max(srcs, key=lambda s: sum(1 for _, x in sq if x == s))
                    out.append(self._fire(now, "syn_flood", dst, "critical",
                        f"SYN flood against {dst}",
                        f"{len(sq)} SYN packets without ACK in {self.t['syn_flood_window']}s from {len(srcs)} source(s)",
                        top, {"target": dst, "sources": len(srcs), "syns": len(sq)}))

                # --- Port scan: one src touching many ports on one host ----------
                if dport is not None:
                    pq = self.ports[(src, dst)]
                    pq.append((now, dport))
                    self._trim(pq, now, self.t["port_scan_window"])
                    distinct = {p for _, p in pq}
                    if len(distinct) >= self.t["port_scan_ports"]:
                        sample = ", ".join(str(p) for p in sorted(distinct)[:8])
                        out.append(self._fire(now, "port_scan", (src, dst), "high",
                            f"Port scan detected from {src}",
                            f"{len(distinct)} distinct ports probed on {dst} in {self.t['port_scan_window']}s (e.g. {sample})",
                            src, {"target": dst, "ports": len(distinct)}))

                # --- Brute force: repeated new connections to one auth port ------
                if dport in AUTH_PORTS:
                    k = (src, dst, dport)
                    aq = self.auth[k]
                    aq.append(now)
                    while aq and aq[0] < now - self.t["brute_window"]:
                        aq.popleft()
                    if len(aq) >= self.t["brute_attempts"]:
                        svc = AUTH_PORTS[dport]
                        out.append(self._fire(now, "brute_force", k, "high",
                            f"{svc} brute force from {src}",
                            f"{len(aq)} connection attempts to {dst}:{dport} ({svc}) in {self.t['brute_window']}s",
                            src, {"target": dst, "service": svc, "attempts": len(aq)}))
        return [a for a in out if a]

    # Ports tied to known C2 / lab-C2 frameworks (override: C2_PORTS=9001,19001,...). 9001/9002 (+19001/19002 fallback)
    # match the teammate's RATaouille testbed (WebSocket agent listener / backend listener).
    C2_PORTS = {int(x) for x in os.getenv("C2_PORTS", "9001,19001,9002,19002,4444,1337,31337,8888").split(",") if x.strip().isdigit()}

    COMMON_PORTS = {20, 21, 22, 25, 53, 80, 110, 123, 143, 443, 445, 465, 587, 993, 995, 3389, 5353, 8080, 8443}

    def _beacon(self, now, ev, flags):
        """C2 beaconing: a host calling the same destination at near-constant intervals."""
        proto, dport = ev.get("proto"), ev.get("dport")
        if proto not in ("TCP", "UDP") or dport is None or dport in (53, 123, 5353, 67, 68, 137, 138, 1900):
            return None
        is_syn = "S" in flags and "A" not in flags
        c2_port = dport in self.C2_PORTS
        if proto == "TCP" and not is_syn and not (c2_port and ev.get("length", 0) > 66):
            return None  # one sample per new connection (or per data burst on a known C2 port: long-lived WebSocket heartbeats)
        key = (ev["src"], ev["dst"], dport, proto)
        q = self.beacons[key]
        if q and now - q[-1] < 1.0:
            # At most one sample per second for every protocol: loopback captures each
            # packet twice (tx+rx), and back-to-back samples would break the jitter math.
            return None
        q.append(now)
        while len(q) > 30 or (q and q[0] < now - 1800):
            q.popleft()
        common = dport in (80, 443, 8080, 8443)
        n = 4 if c2_port else (12 if common else self.t["beacon_min_count"])  # normal web ports need stronger evidence
        if len(q) < n:
            return None
        ts = list(q)[-n:]
        gaps = [b - a for a, b in zip(ts, ts[1:])]
        mean = sum(gaps) / len(gaps)
        if mean < 1.0 or mean > 900:
            return None
        std = (sum((g - mean) ** 2 for g in gaps) / len(gaps)) ** 0.5
        cv = std / mean
        if cv > (0.15 if common else self.t["beacon_max_cv"]):
            return None
        rare = dport not in self.COMMON_PORTS
        tag = " (known C2 port)" if c2_port else ""
        return self._fire(now, "c2_beacon", key, "critical" if rare else "high",
            f"C2 beaconing: {ev['src']} -> {ev['dst']}:{dport}",
            f"{n} callbacks every {mean:.1f}s (jitter {cv*100:.0f}%)" + (f", uncommon port {dport}{tag}" if rare else ""),
            ev["src"], {"target": ev["dst"], "port": dport, "interval": round(mean, 2), "cv": round(cv, 3)})

    def _arp(self, now, ev):
        out = []
        ip, mac = ev.get("arp_psrc"), (ev.get("arp_hwsrc") or "").lower()
        if ev.get("arp_op") == 2 and ip and mac:  # is-at (reply)
            known = self.arp_table.get(ip)
            if known and known != mac:
                out.append(self._fire(now, "arp_spoof", ("conflict", ip), "critical",
                    f"ARP spoofing: {ip} changed MAC",
                    f"{ip} was {known}, now claimed by {mac}. Possible man-in-the-middle.",
                    ip, {"ip": ip, "old_mac": known, "new_mac": mac}))
            else:
                self.arp_table.setdefault(ip, mac)
            q = self.arp_replies[mac]
            q.append(now)
            while q and q[0] < now - self.t["arp_window"]:
                q.popleft()
            if len(q) >= self.t["arp_reply_count"]:
                out.append(self._fire(now, "arp_spoof", ("flood", mac), "high",
                    f"ARP reply flood from {mac}",
                    f"{len(q)} unsolicited ARP replies in {self.t['arp_window']}s from {mac} (claims {ip})",
                    ip, {"mac": mac}))
        return out

    def stats(self):
        return dict(self.counters)
