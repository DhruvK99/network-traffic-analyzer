"""
capture.py
-----------
Packet capture engine. Produces a common "packet record" format regardless
of where the packets came from, so classifier.py and detector.py never need
to know whether the data came from a live interface, a saved .pcap file, or
synthetic test traffic.

PACKET RECORD FORMAT (a plain dict):
    {
        "timestamp": float (unix time),
        "src_ip": str,
        "dst_ip": str,
        "src_port": int or None,
        "dst_port": int or None,
        "protocol": "TCP" | "UDP" | "ICMP" | "ICMPv6" | "DNS" | "HTTP" | "OTHER",
        "length": int (bytes),
        "tcp_flags": str or None   e.g. "S" (SYN), "SA" (SYN-ACK), "A" (ACK), "R", "F"
        "icmp_type": int or None   ICMPv4: 8=request/0=reply; ICMPv6: 128=request/129=reply
    }

THREE CAPTURE MODES:
    1. capture_live()      -- sniff real packets off a network interface.
                               Requires root/admin privileges and an actual
                               interface with traffic. Use this on your own
                               laptop/lab machine for the real demo.
    2. capture_pcap_file()  -- read packets from a .pcap file captured earlier
                               with Wireshark or tcpdump. No special privileges
                               needed. Good for a repeatable, shareable demo.
    3. generate_synthetic_traffic() -- simulates realistic-looking packet
                               records (including optional port scan, SYN flood,
                               ICMP/ICMPv6 flood and baseline-anomaly scenarios) WITHOUT needing any real
                               network access or root privileges. This is
                               what you use to test detector.py and to
                               develop on a machine/VM where live capture
                               isn't possible (e.g. a locked-down lab PC,
                               or this sandboxed dev environment).
"""

import random
import time


# ---------------------------------------------------------------------------
# Mode 1: Live capture (requires scapy + root/admin + a real interface)
# ---------------------------------------------------------------------------
def capture_live(interface=None, packet_count=200, timeout=30):
    """
    Sniffs live packets from a network interface and yields packet records.
    Must be run with root/admin privileges (sudo on Linux/Mac,
    "Run as Administrator" on Windows with Npcap installed).

    interface: e.g. "eth0", "Wi-Fi" (None = scapy's default interface)
    packet_count: stop after this many packets (None = don't limit by count)
    timeout: stop after this many seconds (None = don't limit by time)
    """
    from scapy.all import sniff
    records = []

    def _on_packet(pkt):
        rec = _parse_scapy_packet(pkt)
        if rec:
            records.append(rec)

    sniff(iface=interface, prn=_on_packet, count=packet_count, timeout=timeout, store=False)
    return records


# ---------------------------------------------------------------------------
# Mode 2: Read from a saved .pcap file (no special privileges needed)
# ---------------------------------------------------------------------------
def capture_pcap_file(path):
    """Reads a .pcap/.pcapng file (e.g. captured with Wireshark) and returns
    a list of packet records. Great for a reproducible demo: capture once
    with Wireshark, save the .pcap, and re-run analysis on it anytime."""
    from scapy.all import rdpcap
    packets = rdpcap(path)
    records = []
    for pkt in packets:
        rec = _parse_scapy_packet(pkt)
        if rec:
            records.append(rec)
    return records


def _parse_scapy_packet(pkt):
    """Convert a Scapy packet into the common record format for IPv4 or IPv6.

    The detector pipeline treats addresses as opaque strings, so both dotted
    IPv4 addresses and compressed IPv6 addresses can be used as source/dest
    keys without changing detector algorithms.
    """
    from scapy.all import IP, IPv6, TCP, UDP, ICMP

    # Prefer the outer IPv4 layer in the unlikely case of a tunnel carrying an
    # inner IPv6 layer. Native IPv6 packets use the second branch.
    is_ipv4 = pkt.haslayer(IP)
    is_ipv6 = pkt.haslayer(IPv6)
    if not is_ipv4 and not is_ipv6:
        return None

    ip_layer = pkt[IP] if is_ipv4 else pkt[IPv6]
    record = {
        "timestamp": float(pkt.time),
        "src_ip": ip_layer.src,
        "dst_ip": ip_layer.dst,
        "src_port": None,
        "dst_port": None,
        "protocol": "OTHER",
        "length": len(pkt),
        "tcp_flags": None,
        "icmp_type": None,
    }

    if pkt.haslayer(TCP):
        tcp = pkt[TCP]
        record["src_port"] = int(tcp.sport)
        record["dst_port"] = int(tcp.dport)
        record["tcp_flags"] = _tcp_flags_to_str(tcp.flags)
        # Preserve existing application-layer guesses for both IP families.
        if tcp.dport == 80 or tcp.sport == 80 or tcp.dport == 8080:
            record["protocol"] = "HTTP"
        elif tcp.dport == 53 or tcp.sport == 53:
            record["protocol"] = "DNS"
        else:
            record["protocol"] = "TCP"
    elif pkt.haslayer(UDP):
        udp = pkt[UDP]
        record["src_port"] = int(udp.sport)
        record["dst_port"] = int(udp.dport)
        if udp.dport == 53 or udp.sport == 53:
            record["protocol"] = "DNS"
        else:
            record["protocol"] = "UDP"
    elif is_ipv4 and pkt.haslayer(ICMP):
        record["protocol"] = "ICMP"
        record["icmp_type"] = int(pkt[ICMP].type)
    elif is_ipv6:
        # Scapy represents ICMPv6 message kinds as multiple layer classes
        # (Echo Request/Reply, Neighbor Discovery, errors, etc.). Find the
        # first ICMPv6 layer while preserving its type for detector filtering.
        icmpv6_class = next(
            (layer_class for layer_class in pkt.layers()
             if layer_class.__name__.startswith("ICMPv6")),
            None,
        )
        if icmpv6_class is not None:
            record["protocol"] = "ICMPv6"
            icmpv6_layer = pkt.getlayer(icmpv6_class)
            icmp_type = getattr(icmpv6_layer, "type", None)
            record["icmp_type"] = int(icmp_type) if icmp_type is not None else None

    return record

def _tcp_flags_to_str(flags):
    """scapy gives TCP flags as a FlagValue object; stringify to something
    like 'S', 'SA', 'A', 'R', 'F', 'PA' etc."""
    return str(flags)


# ---------------------------------------------------------------------------
# Mode 3: Synthetic traffic generator (no privileges / real network needed)
# ---------------------------------------------------------------------------
def generate_synthetic_traffic(duration_seconds=60, normal_pps=5,
                                inject_port_scan=False, inject_syn_flood=False,
                                inject_icmp_flood=False, inject_udp_flood=False,
                                seed=None, inject_baseline_anomaly=False,
                                inject_brute_force=False, inject_horizontal_scan=False, inject_beaconing=False):
    """
    Generates a list of synthetic packet records simulating normal traffic
    over `duration_seconds`, with optional injected attack patterns. Every
    injected attack packet is tagged with a hidden "_is_attack" key (True)
    so detector.py's accuracy can be measured against ground truth --
    strip this key before treating records as "real" input if you want a
    completely realistic test.

    This lets your whole team develop and test the classifier/detector
    without needing root privileges, a live network, or real attack tools
    -- useful for early development before you have Wireshark/nmap set up.
    For your final demo, still validate against REAL nmap/nping traffic;
    this generator is a development and unit-testing aid, not a replacement
    for that validation.
    """
    rng = random.Random(seed)
    records = []
    start_time = time.time() - duration_seconds

    normal_devices = [f"192.168.1.{i}" for i in range(10, 20)]
    external_ips = [f"93.184.{rng.randint(1,255)}.{rng.randint(1,255)}" for _ in range(15)]
    common_ports = {"HTTP": 80, "DNS": 53, "HTTPS": 443}

    # ---- Normal background traffic ----
    t = start_time
    while t < start_time + duration_seconds:
        src = rng.choice(normal_devices)
        dst = rng.choice(external_ips)
        proto = rng.choice(["TCP", "UDP", "HTTP", "DNS"])
        dport = common_ports.get(proto, rng.randint(1024, 65535))
        records.append({
            "timestamp": t,
            "src_ip": src,
            "dst_ip": dst,
            "src_port": rng.randint(1024, 65535),
            "dst_port": dport,
            "protocol": "TCP" if proto == "HTTP" else proto,
            "length": rng.randint(64, 1500),
            "tcp_flags": rng.choice(["A", "PA", "S", "SA", "FA"]) if proto in ("TCP", "HTTP") else None,
            "_is_attack": False,
        })
        t += rng.expovariate(normal_pps)  # Poisson-ish arrival process

    # ---- Injected port scan: one attacker IP hits many ports on a target ----
    if inject_port_scan:
        attacker = "10.0.0.66"
        target = rng.choice(normal_devices)
        scan_start = start_time + duration_seconds * 0.4
        for i, port in enumerate(range(1, 120)):
            records.append({
                "timestamp": scan_start + i * 0.02,  # fast, tight timing = scan signature
                "src_ip": attacker,
                "dst_ip": target,
                "src_port": rng.randint(40000, 60000),
                "dst_port": port,
                "protocol": "TCP",
                "length": 60,
                "tcp_flags": "S",   # SYN only, no completed handshake -> scan
                "_is_attack": True,
                "_attack_type": "port_scan",
            })

    # ---- Injected SYN flood: many SYNs from spoofed sources, no handshake ----
    if inject_syn_flood:
        target = rng.choice(normal_devices)
        flood_start = start_time + duration_seconds * 0.7
        for i in range(300):
            fake_src = f"172.16.{rng.randint(0,255)}.{rng.randint(1,254)}"
            records.append({
                "timestamp": flood_start + i * 0.003,  # very high rate
                "src_ip": fake_src,
                "dst_ip": target,
                "src_port": rng.randint(1024, 65535),
                "dst_port": 80,
                "protocol": "TCP",
                "length": 60,
                "tcp_flags": "S",
                "_is_attack": True,
                "_attack_type": "syn_flood",
                "_flood_target": target,
            })

    # ---- Injected baseline anomaly: unusual destination diversity ----
    # This scenario has an independent RNG so enabling it never changes the
    # existing background, port-scan, SYN-flood, or ICMP-flood traffic.
    if inject_baseline_anomaly:
        baseline_rng = random.Random(None if seed is None else seed + 3000)
        baseline_start = int(start_time + duration_seconds * 0.55)

        # Prefer a regular background host with enough observed history for
        # the detector's default warm-up. The attack source is therefore not
        # a brand-new synthetic attacker with no learned baseline.
        prior_buckets = {}
        for record in records:
            if record.get("timestamp", baseline_start) >= baseline_start:
                continue
            source = record.get("src_ip")
            if source in normal_devices:
                prior_buckets.setdefault(source, set()).add(
                    int(record["timestamp"])
                )
        eligible = [
            ip for ip, buckets in prior_buckets.items()
            if len(buckets) >= 5 and max(buckets) - min(buckets) >= 10
        ]
        if eligible:
            attacker = baseline_rng.choice(sorted(eligible))
        else:
            # This fallback mostly serves very short or extremely quiet runs;
            # the standard 60-second demo chooses a well-established host.
            attacker = normal_devices[0]

        # Probe one fixed TCP port on 15 distinct hosts each second. The
        # source has low SYN volume per destination and only one distinct port,
        # so the existing port-scan and SYN-flood signatures do not match.
        targets = [f"198.51.100.{i}" for i in range(1, 16)]
        for second in range(6):
            bucket_start = baseline_start + second
            for target in targets:
                records.append({
                    "timestamp": bucket_start + 0.05 + baseline_rng.random() * 0.8,
                    "src_ip": attacker,
                    "dst_ip": target,
                    "src_port": baseline_rng.randint(40000, 60000),
                    "dst_port": 445,
                    "protocol": "TCP",
                    "length": 60,
                    "tcp_flags": "S",
                    "_is_attack": True,
                    "_attack_type": "baseline_anomaly",
                })

    # ---- Injected ICMP flood: one attacker sends a burst of echo requests ----
    # Uses its own random generator so that turning this option on or off
    # never changes the traffic produced for the other options (same seed =
    # same port scan / SYN flood as before).
    if inject_icmp_flood:
        icmp_rng = random.Random(None if seed is None else seed + 1000)

        # Normal background pings (about one every 2 seconds) with replies.
        t = start_time
        while t < start_time + duration_seconds:
            src = icmp_rng.choice(normal_devices)
            dst = icmp_rng.choice(external_ips)
            records.append({
                "timestamp": t, "src_ip": src, "dst_ip": dst,
                "src_port": None, "dst_port": None, "protocol": "ICMP",
                "length": 98, "tcp_flags": None, "icmp_type": 8,
                "_is_attack": False,
            })
            records.append({
                "timestamp": t + 0.02, "src_ip": dst, "dst_ip": src,
                "src_port": None, "dst_port": None, "protocol": "ICMP",
                "length": 98, "tcp_flags": None, "icmp_type": 0,
                "_is_attack": False,
            })
            t += icmp_rng.expovariate(0.5)

        # The flood: 400 echo requests at about 250 per second. The target
        # answers each one with an echo reply (which is normal behaviour, and
        # must NOT be reported as a second flood against the attacker).
        attacker = "10.0.0.77"
        target = icmp_rng.choice(normal_devices)
        flood_start = start_time + duration_seconds * 0.55
        for i in range(400):
            ts = flood_start + i * 0.004
            records.append({
                "timestamp": ts, "src_ip": attacker, "dst_ip": target,
                "src_port": None, "dst_port": None, "protocol": "ICMP",
                "length": 98, "tcp_flags": None, "icmp_type": 8,
                "_is_attack": True, "_attack_type": "icmp_flood",
            })
            records.append({
                "timestamp": ts + 0.0005, "src_ip": target, "dst_ip": attacker,
                "src_port": None, "dst_port": None, "protocol": "ICMP",
                "length": 98, "tcp_flags": None, "icmp_type": 0,
                "_is_attack": False,
            })

    # ---- Injected UDP flood: one attacker sends a fast one-way burst ----
    # Own random generator again, so the other options are unaffected.
    # Also adds a NORMAL fast two-way UDP stream (like a QUIC video download:
    # data packets one way, a small acknowledgement for every few packets
    # coming back). It is faster than the flood threshold, so a detector that
    # only counted packets would wrongly flag it. It must NOT be reported.
    if inject_udp_flood:
        udp_rng = random.Random(None if seed is None else seed + 2000)

        client = udp_rng.choice(normal_devices)
        server = "203.0.113.50"
        client_port = udp_rng.randint(40000, 60000)
        stream_start = start_time + duration_seconds * 0.15
        stream_len = min(10.0, duration_seconds * 0.2)
        for i in range(int(stream_len * 150)):          # 150 data packets/s
            ts = stream_start + i / 150
            records.append({
                "timestamp": ts, "src_ip": server, "dst_ip": client,
                "src_port": 443, "dst_port": client_port, "protocol": "UDP",
                "length": 1200, "tcp_flags": None, "_is_attack": False,
            })
            if i % 3 == 2:                              # ack every 3rd packet
                records.append({
                    "timestamp": ts + 0.001, "src_ip": client, "dst_ip": server,
                    "src_port": client_port, "dst_port": 443, "protocol": "UDP",
                    "length": 80, "tcp_flags": None, "_is_attack": False,
                })

        # The flood: 600 UDP packets at about 250 per second to port 9999.
        # Nothing is sent back over UDP (a closed port answers with ICMP).
        attacker = "10.0.0.88"
        target = udp_rng.choice(normal_devices)
        attacker_port = udp_rng.randint(40000, 60000)
        flood_start = start_time + duration_seconds * 0.6
        for i in range(600):
            records.append({
                "timestamp": flood_start + i * 0.004, "src_ip": attacker,
                "dst_ip": target, "src_port": attacker_port, "dst_port": 9999,
                "protocol": "UDP", "length": 512, "tcp_flags": None,
                "_is_attack": True, "_attack_type": "udp_flood",
            })

    # ---- Injected brute-force attempt burst and benign lookalikes ----
    # An independent RNG keeps the existing scenarios byte-for-byte stable
    # when the new option is enabled.
    if inject_brute_force:
        brute_rng = random.Random(None if seed is None else seed + 4000)

        # Benign SSH use: only three new connections to the same login service.
        ssh_client = "192.168.2.21"
        ssh_server = "203.0.113.22"
        ssh_ports = brute_rng.sample(range(20000, 30000), 3)
        ssh_start = start_time + duration_seconds * 0.08
        for i, sport in enumerate(ssh_ports):
            records.append({
                "timestamp": ssh_start + i * 5.0,
                "src_ip": ssh_client, "dst_ip": ssh_server,
                "src_port": sport, "dst_port": 22, "protocol": "TCP",
                "length": 60, "tcp_flags": "S", "_is_attack": False,
            })

        # Benign browser behaviour: many HTTPS connections are intentionally
        # outside the brute-force service list and must never be counted.
        browser = "192.168.2.20"
        browser_ports = brute_rng.sample(range(30000, 50000), 100)
        browser_start = start_time + duration_seconds * 0.12
        for i, sport in enumerate(browser_ports):
            records.append({
                "timestamp": browser_start + i * 0.01,
                "src_ip": browser, "dst_ip": f"198.18.0.{i + 1}",
                "src_port": sport, "dst_port": 443, "protocol": "TCP",
                "length": 60, "tcp_flags": "S", "_is_attack": False,
            })

        # Attack: about 60 unique source ports against one SSH target over 20s.
        brute_attacker = "10.0.0.90"
        brute_target = "192.168.1.15"
        attack_start = start_time + duration_seconds * 0.30
        attack_ports = brute_rng.sample(range(50000, 65000), 60)
        for i, sport in enumerate(attack_ports):
            records.append({
                "timestamp": attack_start + i * (20.0 / 60.0),
                "src_ip": brute_attacker, "dst_ip": brute_target,
                "src_port": sport, "dst_port": 22, "protocol": "TCP",
                "length": 60, "tcp_flags": "S", "_is_attack": True,
                "_attack_type": "brute_force",
            })

    # ---- Injected horizontal scan: one source probes many hosts on one port ----
    # Uses a separate RNG (+5000) and does not change the existing baseline
    # anomaly fixture, which intentionally has a similar port-445 signature.
    if inject_horizontal_scan:
        horizontal_rng = random.Random(None if seed is None else seed + 5000)
        horizontal_attacker = "10.0.0.99"
        horizontal_port = 3389
        horizontal_start = start_time + duration_seconds * 0.42
        horizontal_sports = horizontal_rng.sample(range(30000, 50000), 20)
        for i, sport in enumerate(horizontal_sports):
            records.append({
                "timestamp": horizontal_start + i * 0.15,
                "src_ip": horizontal_attacker,
                "dst_ip": f"203.0.113.{100 + i}",
                "src_port": sport, "dst_port": horizontal_port,
                "protocol": "TCP", "length": 60, "tcp_flags": "S",
                "_is_attack": True, "_attack_type": "horizontal_scan",
            })

    # ---- Injected beaconing: a regular TCP check-in to one endpoint ----
    # Independent RNG (+6000) keeps all existing seeded scenarios unchanged.
    # The sequence spans about ten minutes regardless of duration_seconds;
    # this preserves the requested 30 +/- 1 second cadence even in the common
    # 60-second all-scenarios demo. A separate irregular host is a negative.
    if inject_beaconing:
        beacon_rng = random.Random(None if seed is None else seed + 6000)
        beacon_gaps = [beacon_rng.uniform(29.0, 31.0) for _ in range(20)]
        elapsed = sum(beacon_gaps)
        beacon_start = time.time() - elapsed
        beacon_attacker = "10.0.0.110"
        beacon_target = "203.0.113.210"
        beacon_port = 8443
        beacon_sports = beacon_rng.sample(range(50000, 65000), 21)
        timestamps = [beacon_start]
        for gap in beacon_gaps:
            timestamps.append(timestamps[-1] + gap)
        for ts, sport in zip(timestamps, beacon_sports):
            records.append({
                "timestamp": ts, "src_ip": beacon_attacker, "dst_ip": beacon_target,
                "src_port": sport, "dst_port": beacon_port, "protocol": "TCP",
                "length": 60, "tcp_flags": "S", "_is_attack": True,
                "_attack_type": "beaconing",
            })

        # This source hits the same endpoint irregularly. It has >= 8 starts,
        # but its gap CV is deliberately high and so it must stay quiet.
        irregular_src = "192.168.2.40"
        irregular_target = "203.0.113.211"
        irregular_offsets = [0.0, 9.0, 31.0, 36.0, 92.0, 101.0,
                             175.0, 183.0, 250.0, 262.0, 400.0, 590.0]
        irregular_base = time.time() - 590.0
        irregular_sports = beacon_rng.sample(range(35000, 45000), len(irregular_offsets))
        for offset, sport in zip(irregular_offsets, irregular_sports):
            records.append({
                "timestamp": irregular_base + offset, "src_ip": irregular_src,
                "dst_ip": irregular_target, "src_port": sport, "dst_port": beacon_port,
                "protocol": "TCP", "length": 60, "tcp_flags": "S", "_is_attack": False,
            })

    records.sort(key=lambda r: r["timestamp"])
    return records
