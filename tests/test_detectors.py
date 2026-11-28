"""Rule detectors: each attack type must fire, and normal traffic must stay quiet."""
import random

from sentinel.detectors import DetectionEngine

VICTIM = "192.168.1.10"


def ev(ts, src, dst, dport, proto="TCP", flags="S", length=60, sport=None):
    return {"ts": ts, "src": src, "dst": dst, "sport": sport or random.randint(1024, 65000),
            "dport": dport, "proto": proto, "flags": flags, "length": length}


def run(events):
    eng = DetectionEngine()
    alerts = []
    for e in events:
        alerts += eng.process(e)
    return alerts


def types(alerts):
    return {a["alert_type"] for a in alerts}


def test_port_scan_detected():
    alerts = run([ev(1000 + i * 0.01, "198.51.100.23", VICTIM, p) for i, p in enumerate(range(20, 80))])
    assert "port_scan" in types(alerts)
    assert all(a["source_ip"] == "198.51.100.23" for a in alerts if a["alert_type"] == "port_scan")


def test_ssh_brute_force_detected():
    alerts = run([ev(1000 + i * 0.5, "198.51.100.99", VICTIM, 22, sport=50000 + i) for i in range(25)])
    brute = [a for a in alerts if a["alert_type"] == "brute_force"]
    assert brute and brute[0]["extra"]["service"] == "SSH"


def test_syn_flood_detected():
    alerts = run([ev(1000 + i * 0.005, "203.0.113.77", VICTIM, 80) for i in range(200)])
    assert "syn_flood" in types(alerts)


def test_ddos_detected():
    alerts = run([ev(1000 + i * 0.01, f"45.33.{i % 50}.{i % 200 + 1}", VICTIM, 443, flags="A", length=900)
                  for i in range(400)])
    assert "ddos" in types(alerts)


def test_c2_beaconing_detected():
    # one callback every 5 s with ~10% jitter to a known C2 port
    rnd = random.Random(1)
    events = [ev(1000 + i * 5 + rnd.uniform(-0.5, 0.5), "192.168.1.55", "203.0.113.50", 4444) for i in range(12)]
    alerts = run(events)
    c2 = [a for a in alerts if a["alert_type"] == "c2_beacon"]
    assert c2 and c2[0]["source_ip"] == "192.168.1.55"


def test_irregular_traffic_is_not_c2():
    rnd = random.Random(2)
    t, events = 1000.0, []
    for _ in range(12):
        t += 1 + rnd.expovariate(1 / 30)  # random (Poisson-like) gaps, ordinary port (8+ samples are needed to judge)
        events.append(ev(t, "192.168.1.60", "203.0.113.51", 7777))
    assert "c2_beacon" not in types(run(events))


def test_arp_spoofing_detected():
    def arp(ts, mac):
        return {"ts": ts, "proto": "ARP", "arp_op": 2, "arp_hwsrc": mac, "arp_psrc": "192.168.1.1", "src": "192.168.1.1", "dst": "192.168.1.5"}
    alerts = run([arp(1000, "aa:aa:aa:aa:aa:aa"), arp(1001, "bb:bb:bb:bb:bb:bb")])
    assert "arp_spoof" in types(alerts)


def test_normal_browsing_has_no_alerts():
    rnd = random.Random(3)
    events = []
    for i in range(10):
        src = f"192.168.1.{20 + i}"
        for j in range(rnd.randint(5, 20)):
            events.append(ev(1000 + i * 2 + j * 0.05, src, "142.250.180.14", 443, flags="A" if j else "S",
                             length=rnd.randint(60, 1400)))
    assert run(events) == []


def test_cooldown_prevents_alert_spam():
    eng = DetectionEngine()
    alerts = []
    for i in range(300):
        alerts += eng.process(ev(1000 + i * 0.01, "198.51.100.23", VICTIM, 20 + (i % 60)))
    assert len([a for a in alerts if a["alert_type"] == "port_scan"]) == 1
