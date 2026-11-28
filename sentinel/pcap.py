"""Offline PCAP analysis: replay packets through the rule detectors and the ML flow classifier."""
import time
from collections import Counter

from sentinel import ml
from sentinel.detectors import DetectionEngine

try:
    from scapy.all import ARP, ICMP, IP, TCP, UDP, PcapReader
except ImportError:  # pragma: no cover
    PcapReader = None


def packet_to_event(p):
    ev = {"ts": float(p.time), "length": len(p), "proto": "OTHER"}
    if p.haslayer(ARP):
        a = p[ARP]
        ev.update(proto="ARP", arp_op=int(a.op), arp_hwsrc=a.hwsrc, arp_psrc=a.psrc, src=a.psrc, dst=a.pdst)
        return ev
    if not p.haslayer(IP):
        return None
    ev.update(src=p[IP].src, dst=p[IP].dst)
    if p.haslayer(TCP):
        t = p[TCP]
        ev.update(proto="TCP", sport=int(t.sport), dport=int(t.dport), flags=str(t.flags), payload=len(t.payload))
    elif p.haslayer(UDP):
        u = p[UDP]
        ev.update(proto="UDP", sport=int(u.sport), dport=int(u.dport), payload=len(u.payload))
    elif p.haslayer(ICMP):
        ev.update(proto="ICMP")
    return ev


def analyse(path, shared_detector, max_packets=500000):
    if PcapReader is None:
        raise RuntimeError("scapy is not installed")
    engine = DetectionEngine()
    local = ml.Detector()
    local.bundle = shared_detector.ensure_model()
    protos, talkers, alerts, ai = Counter(), Counter(), [], []
    first = last = None
    n = 0
    t0 = time.time()
    with PcapReader(path) as rd:
        for p in rd:
            n += 1
            if n > max_packets:
                break
            ev = packet_to_event(p)
            if ev is None:
                protos["OTHER"] += 1
                continue
            first = ev["ts"] if first is None else first
            last = ev["ts"]
            protos[ev["proto"]] += 1
            if ev.get("src"):
                talkers[ev["src"]] += 1
            for a in engine.process(ev):
                alerts.append(a)
            local.feed(ev)
            if n % 500 == 0:
                ai += local.flush(now=ev["ts"])
    ai += local.flush(force=True)
    seen, ai_out = set(), []
    for d in ai:
        k = (d["src"], d["label"])
        if k in seen:
            continue
        seen.add(k)
        ai_out.append({"src": d["src"], "dst": d["dst"], "dport": d["dport"],
                       "label": d["label"] if d["attack"] else "anomaly",
                       "confidence": round(d["confidence"], 3), "anomaly_score": d["anomaly_score"]})
    return {"packets": n, "duration": round(last - first, 2) if first and last else 0,
            "protocols": dict(protos), "top_talkers": talkers.most_common(8),
            "alerts": [{"alert_type": a["alert_type"], "severity": a["severity"], "title": a["title"],
                        "description": a["description"], "source_ip": a["source_ip"]} for a in alerts],
            "ai": ai_out[:50], "analysis_seconds": round(time.time() - t0, 2)}
