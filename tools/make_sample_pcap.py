#!/usr/bin/env python3
"""Create samples/sample_attacks.pcap: normal browsing + port scan + SSH brute force + C2 beaconing (for PCAP analysis demo)."""
import os, random
from scapy.all import Ether, IP, TCP, UDP, wrpcap
out = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "samples")
os.makedirs(out, exist_ok=True)
pk, t = [], 1_700_000_000.0
def add(p, ts): p.time = ts; pk.append(p)
ts = t
for i in range(60):  # normal web (irregular timing)
    c = f"192.168.1.{random.randint(20,30)}"; sp = random.randint(30000, 60000); ts += random.expovariate(1/3.0)
    add(Ether()/IP(src=c, dst="142.250.180.14")/TCP(sport=sp, dport=443, flags="S"), ts)
    add(Ether()/IP(src="142.250.180.14", dst=c)/TCP(sport=443, dport=sp, flags="SA"), ts + .02)
    for k in range(random.randint(3, 12)): add(Ether()/IP(src=c, dst="142.250.180.14")/TCP(sport=sp, dport=443, flags="PA")/("x"*random.randint(50, 900)), ts + .05 + k * .02)
for i, port in enumerate(range(1, 120)):  # port scan
    add(Ether()/IP(src="198.51.100.23", dst="192.168.1.10")/TCP(sport=40000+i, dport=port, flags="S"), t + 5 + i * 0.02)
for i in range(30):  # ssh brute force
    add(Ether()/IP(src="198.51.100.99", dst="192.168.1.10")/TCP(sport=50000+i, dport=22, flags="S"), t + 10 + i * 0.5)
for i in range(14):  # C2 beacon every 30s
    ts = t + i * 30 + random.uniform(-1, 1)
    add(Ether()/IP(src="192.168.1.77", dst="192.168.1.200")/TCP(sport=51000+i, dport=9001, flags="S"), ts)
pk.sort(key=lambda p: p.time)
wrpcap(os.path.join(out, "sample_attacks.pcap"), pk)
print("wrote", os.path.join(out, "sample_attacks.pcap"), len(pk), "packets")
