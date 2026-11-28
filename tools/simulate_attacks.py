#!/usr/bin/env python3
"""Send realistic attack traffic summaries to a running Sentinel server (UDP, same channel as agent.py).

No real packets are sent to anyone: this only feeds events to the detectors so you can demo and test.
  python tools/simulate_attacks.py port_scan syn_flood ddos brute_force c2 c2_ws normal
  python tools/simulate_attacks.py all
Env: AGENT_SERVER_IP (default 127.0.0.1), AGENT_SERVER_PORT (default 5000), AGENT_TOKEN (if the server uses one)
"""
import json, os, random, socket, sys, time

HOST, PORT = os.getenv("AGENT_SERVER_IP", "127.0.0.1"), int(os.getenv("AGENT_SERVER_PORT", "5000"))
sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
VICTIM = "192.168.1.10"


def send(events):
    for i in range(0, len(events), 100):
        msg = {"type": "sentinel_events", "events": events[i:i + 100]}
        if os.getenv("AGENT_TOKEN"):
            msg["token"] = os.getenv("AGENT_TOKEN")
        sock.sendto(json.dumps(msg).encode(), (HOST, PORT))
        time.sleep(0.05)


def ev(ts, src, dst, dport, proto="TCP", flags="S", length=60, sport=None):
    return {"ts": ts, "src": src, "dst": dst, "sport": sport or random.randint(1024, 65000), "dport": dport,
            "proto": proto, "flags": flags, "length": length}


def port_scan(src="198.51.100.23"):
    t = time.time(); send([ev(t + i * 0.01, src, VICTIM, p) for i, p in enumerate(range(20, 80))])


def syn_flood(src="203.0.113.77"):
    t = time.time(); send([ev(t + i * 0.005, src, VICTIM, 80) for i in range(200)])


def ddos():
    t = time.time()
    send([ev(t + i * 0.01, f"45.33.{random.randint(1,250)}.{random.randint(1,250)}", VICTIM, 443, flags="A", length=900) for i in range(400)])


def brute_force(src="198.51.100.99"):
    """25 FTP/SSH login attempts. Shaped like CICIDS2017 *-Patator flows: ~9 small packets out, ~10 back, ~4 s per attempt."""
    t = time.time(); evs = []
    for i in range(25):
        sp, t0 = 50000 + i, t + i * 0.5
        evs.append(ev(t0, src, VICTIM, 22, flags="S", sport=sp))
        for k in range(8):
            evs.append(ev(t0 + .2 + k * .45, src, VICTIM, 22, flags="PA", length=54 + random.randint(5, 16), sport=sp))
        for k in range(10):
            evs.append(ev(t0 + .1 + k * .4, VICTIM, src, sp, flags="PA", length=54 + random.randint(10, 28), sport=22))
    send(evs)


def http_flood(src="203.0.113.9"):
    """Layer-7 DoS shaped like CICIDS2017 DDoS (LOIC) flows: tiny requests, big responses, many connections."""
    t = time.time(); evs = []
    for i in range(60):
        sp, t0 = 40000 + i, t + i * 0.05
        evs.append(ev(t0, src, VICTIM, 80, flags="S", sport=sp))
        for k in range(3):
            evs.append(ev(t0 + .3 + k * .5, src, VICTIM, 80, flags="PA", length=54 + 9, sport=sp))
        for k in range(4):
            evs.append(ev(t0 + .1 + k * .5, VICTIM, src, sp, flags="PA", length=54 + 1450, sport=80))
    send(evs)


def c2(src="192.168.1.55", dst="203.0.113.50", port=4444, beats=12, period=5.0):
    """Beaconing: periodic callbacks with ~10% jitter (timestamps are backdated so the demo is instant)."""
    t = time.time() - beats * period
    evs = []
    for i in range(beats):
        t0 = t + i * period + random.uniform(-0.1, 0.1) * period
        evs.append(ev(t0, src, dst, port, flags="S"))
        evs.append(ev(t0 + 0.02, dst, src, 49152, flags="SA", sport=port))
        evs.append(ev(t0 + 0.05, src, dst, port, flags="A", length=120))
    send(evs)


def c2_ws_heartbeat(src="192.168.1.77", dst="192.168.1.200", port=9001, beats=8, period=30.0):
    """Long-lived WebSocket to a known C2 port: one SYN, then a small data burst every ~30s (idle heartbeat)."""
    t = time.time() - beats * period
    evs = [ev(t - 1, src, dst, port, flags="S", sport=51000)]
    for i in range(beats):
        t0 = t + i * period + random.uniform(-1.5, 1.5)
        evs.append(ev(t0, src, dst, port, flags="PA", length=210, sport=51000))
        evs.append(ev(t0 + 0.03, dst, src, 51000, flags="PA", length=90, sport=port))
    send(evs)


def normal():
    t = time.time(); evs = []
    for i in range(10):
        src = f"192.168.1.{random.randint(20, 40)}"
        for j in range(random.randint(5, 20)):
            evs.append(ev(t + i + j * 0.05, src, "142.250.180.14", 443, flags="A" if j else "S", length=random.randint(60, 1400)))
    send(evs)


ATT = {"port_scan": port_scan, "syn_flood": syn_flood, "ddos": ddos, "brute_force": brute_force, "c2": c2, "c2_ws": c2_ws_heartbeat, "http_flood": http_flood, "normal": normal}
if __name__ == "__main__":
    names = sys.argv[1:] or ["all"]
    if "all" in names:
        names = ["normal", "port_scan", "brute_force", "syn_flood", "ddos", "c2", "c2_ws"]
    for n in names:
        print("sending", n); ATT[n](); time.sleep(1.5)
