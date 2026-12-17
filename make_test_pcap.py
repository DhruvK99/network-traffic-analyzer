"""
make_test_pcap.py
------------------
Writes a REAL .pcap file (standard libpcap format, same as Wireshark/tcpdump
produce) containing normal traffic, a port scan, and a SYN flood. Nothing is
sent on the network -- packets are only written to a file.

Purpose: test the --pcap code path (rdpcap + scapy packet parsing), which is
different from the synthetic path, without needing a live network or root.

Usage:
    python3 make_test_pcap.py            # writes test_capture.pcap
    python3 main.py --pcap test_capture.pcap
"""

import random
from scapy.all import IP, TCP, UDP, DNS, DNSQR, ICMP, Ether, Raw, wrpcap

rng = random.Random(3)
packets = []
t = 1_700_000_000.0  # fixed start time


def add(pkt, ts):
    pkt.time = ts
    packets.append(pkt)


clients = [f"192.168.1.{i}" for i in range(10, 16)]
servers = ["93.184.216.34", "142.250.80.46", "151.101.1.69", "8.8.8.8"]

# ---- Normal traffic: 60 seconds ----
ts = t
while ts < t + 60:
    c, s = rng.choice(clients), rng.choice(servers)
    kind = rng.choice(["http", "https", "dns", "udp", "icmp"])
    sport = rng.randint(1024, 65000)
    if kind == "http":
        pkt = Ether() / IP(src=c, dst=s) / TCP(sport=sport, dport=80, flags="PA") / Raw(b"x" * rng.randint(20, 900))
    elif kind == "https":
        pkt = Ether() / IP(src=c, dst=s) / TCP(sport=sport, dport=443, flags="A") / Raw(b"x" * rng.randint(20, 900))
    elif kind == "dns":
        pkt = Ether() / IP(src=c, dst="8.8.8.8") / UDP(sport=sport, dport=53) / DNS(rd=1, qd=DNSQR(qname="example.com"))
    elif kind == "udp":
        pkt = Ether() / IP(src=c, dst=s) / UDP(sport=sport, dport=rng.randint(1024, 60000)) / Raw(b"y" * 100)
    else:
        pkt = Ether() / IP(src=c, dst=s) / ICMP()
    add(pkt, ts)
    ts += rng.expovariate(8)

# ---- Port scan at t+20s: attacker -> one target, ports 1-150, SYN only ----
attacker, target = "10.0.0.66", "192.168.1.12"
for i, port in enumerate(range(1, 151)):
    add(Ether() / IP(src=attacker, dst=target) / TCP(sport=45000 + i, dport=port, flags="S"),
        t + 20 + i * 0.01)

# ---- SYN flood at t+40s: spoofed sources -> 192.168.1.13:80 ----
for i in range(400):
    fake = f"172.16.{rng.randint(0,255)}.{rng.randint(1,254)}"
    add(Ether() / IP(src=fake, dst="192.168.1.13") / TCP(sport=rng.randint(1024, 65000), dport=80, flags="S"),
        t + 40 + i * 0.004)

packets.sort(key=lambda p: p.time)
wrpcap("test_capture.pcap", packets)
print(f"Wrote test_capture.pcap with {len(packets)} packets")
