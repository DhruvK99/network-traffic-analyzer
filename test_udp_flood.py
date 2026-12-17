"""
test_udp_flood.py
------------------
Run with:   python3 test_udp_flood.py

Checks that the UDP flood detector fires on a one-way flood, stays quiet on
normal and fast two-way UDP traffic (a video stream, DNS), ignores TCP, ICMP
and multicast, handles spoofed sources and the loopback case used in the real
Nping test, reads real .pcap files, and that the other detectors still give
the same results as before.
"""

import io
import os
import sys
import tempfile
import unittest
from contextlib import redirect_stderr
from unittest.mock import patch

from capture import capture_pcap_file, generate_synthetic_traffic
from detector import AnomalyDetector
from detectors_extra import (IcmpFloodDetector, UdpFloodDetector,
                             evaluate_udp_flood)
from main import main as cli_main, run_analysis

try:
    import scapy.all  # noqa: F401
    HAVE_SCAPY = True
except ImportError:
    HAVE_SCAPY = False

HERE = os.path.dirname(os.path.abspath(__file__))
SAVED_CAPTURE_FILES = ("scan.pcap", "scan2.pcap", "flood.pcap",
                       "icmp.pcap", "icmp2.pcap")
HAVE_SAVED_CAPTURES = any(
    os.path.exists(os.path.join(HERE, name)) for name in SAVED_CAPTURE_FILES
)


def udp(ts, src, dst, sport=50000, dport=9999, length=512, protocol="UDP"):
    return {"timestamp": ts, "src_ip": src, "dst_ip": dst, "src_port": sport,
            "dst_port": dport, "protocol": protocol, "length": length,
            "tcp_flags": None, "icmp_type": None}


def flood(src="10.0.0.88", dst="192.168.1.5", n=600, start=0.0, gap=0.004, **kw):
    return [udp(start + i * gap, src, dst, **kw) for i in range(n)]


class UdpFloodDetectorTests(unittest.TestCase):

    def test_one_way_flood_is_detected(self):
        alerts = UdpFloodDetector().detect(flood())
        self.assertEqual(len(alerts), 1)
        a = alerts[0]
        self.assertEqual(a["type"], "udp_flood")
        self.assertEqual(a["dst_ip"], "192.168.1.5")
        self.assertEqual(a["src_ip"], "10.0.0.88")
        ev = a["evidence"]
        self.assertEqual(ev["top_dst_port"], 9999)
        self.assertEqual(ev["distinct_sources"], 1)
        self.assertEqual(ev["reply_ratio"], 0.0)
        self.assertFalse(ev["likely_spoofed"])
        self.assertEqual(ev["packets_in_burst"], 600)
        self.assertEqual(ev["bytes_in_burst"], 600 * 512)

    def test_normal_sparse_udp_is_not_flagged(self):
        records = [udp(float(i), "192.168.1.10", "8.8.8.8", dport=5000)
                   for i in range(300)]
        self.assertEqual(UdpFloodDetector().detect(records), [])

    def test_fast_two_way_stream_is_not_flagged(self):
        """Like a QUIC video download: 150 packets/s to the client, with a
        small acknowledgement back for every third packet."""
        records = []
        for i in range(1500):                          # 10 seconds
            ts = i / 150
            records.append(udp(ts, "203.0.113.50", "192.168.1.5",
                               sport=443, dport=51000, length=1200))
            if i % 3 == 2:
                records.append(udp(ts + 0.001, "192.168.1.5", "203.0.113.50",
                                   sport=51000, dport=443, length=80))
        self.assertEqual(UdpFloodDetector().detect(records), [])

    def test_same_stream_without_replies_is_flagged(self):
        """Proves that it is the missing replies that make the difference."""
        records = [udp(i / 150, "203.0.113.50", "192.168.1.5",
                       sport=443, dport=51000, length=1200) for i in range(1500)]
        self.assertEqual(len(UdpFloodDetector().detect(records)), 1)

    def test_max_reply_ratio_can_be_tuned(self):
        records = []
        for i in range(1500):
            ts = i / 150
            records.append(udp(ts, "203.0.113.50", "192.168.1.5",
                               sport=443, dport=51000))
            if i % 4 == 3:                              # 25% replies
                records.append(udp(ts + 0.001, "192.168.1.5", "203.0.113.50",
                                   sport=51000, dport=443))
        self.assertEqual(UdpFloodDetector().detect(records), [])              # 0.25 >= 0.2
        self.assertEqual(len(UdpFloodDetector(max_reply_ratio=0.5).detect(records)), 1)

    def test_dns_labelled_udp_flood_is_counted(self):
        records = flood(dport=53, protocol="DNS")
        self.assertEqual(len(UdpFloodDetector().detect(records)), 1)

    def test_tcp_dns_records_are_not_counted_as_udp(self):
        records = []
        for r in flood(dport=53, protocol="DNS"):
            r["tcp_flags"] = "PA"                       # TCP carries flags
            records.append(r)
        self.assertEqual(UdpFloodDetector().detect(records), [])

    def test_tcp_and_icmp_floods_are_not_udp_floods(self):
        syns = [{"timestamp": i * 0.004, "src_ip": "10.0.0.9", "dst_ip": "192.168.1.5",
                 "src_port": 4000 + i, "dst_port": 80, "protocol": "TCP",
                 "length": 60, "tcp_flags": "S"} for i in range(500)]
        pings = [{"timestamp": i * 0.004, "src_ip": "10.0.0.9", "dst_ip": "192.168.1.5",
                  "src_port": None, "dst_port": None, "protocol": "ICMP",
                  "length": 98, "tcp_flags": None, "icmp_type": 8} for i in range(500)]
        self.assertEqual(UdpFloodDetector().detect(syns + pings), [])

    def test_multicast_and_broadcast_destinations_are_ignored(self):
        for dst in ("224.0.0.251", "239.255.255.250", "255.255.255.255"):
            self.assertEqual(UdpFloodDetector().detect(flood(dst=dst, dport=5353)), [], dst)

    def test_directed_broadcast_destination_ending_in_255_is_ignored(self):
        records = flood(dst="192.168.1.255", dport=9999)
        self.assertEqual(UdpFloodDetector().detect(records), [])

    def test_spoofed_sources_are_detected_and_marked(self):
        records = [udp(i * 0.004, f"172.16.{i // 250}.{i % 250 + 1}", "192.168.1.5",
                       sport=1024 + i) for i in range(600)]
        alerts = UdpFloodDetector().detect(records)
        self.assertEqual(len(alerts), 1)
        self.assertIsNone(alerts[0]["src_ip"])
        self.assertTrue(alerts[0]["evidence"]["likely_spoofed"])

    def test_flood_to_random_ports_is_detected(self):
        records = [udp(i * 0.004, "10.0.0.88", "192.168.1.5", dport=1024 + i)
                   for i in range(600)]
        alerts = UdpFloodDetector().detect(records)
        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0]["evidence"]["distinct_dst_ports"], 600)

    def test_loopback_flood_is_detected(self):
        """The real Nping test: attacker and victim are both 127.0.0.1, and the
        kernel answers a closed port with ICMP port unreachable (not UDP)."""
        records = flood(src="127.0.0.1", dst="127.0.0.1", n=500, gap=0.01,
                        sport=53211, dport=9999)
        for i in range(0, 500, 10):                     # rate-limited ICMP errors
            records.append({"timestamp": i * 0.01 + 0.0002, "src_ip": "127.0.0.1",
                            "dst_ip": "127.0.0.1", "src_port": None, "dst_port": None,
                            "protocol": "ICMP", "length": 56, "tcp_flags": None,
                            "icmp_type": 3})
        alerts = UdpFloodDetector().detect(records)
        self.assertEqual([a["dst_ip"] for a in alerts], ["127.0.0.1"])
        self.assertEqual(alerts[0]["evidence"]["reply_ratio"], 0.0)

    def test_loopback_two_way_echo_is_not_flagged(self):
        records = []
        for i in range(500):
            records.append(udp(i * 0.01, "127.0.0.1", "127.0.0.1", sport=53211, dport=9999))
            records.append(udp(i * 0.01 + 0.0002, "127.0.0.1", "127.0.0.1",
                               sport=9999, dport=53211))
        self.assertEqual(UdpFloodDetector().detect(records), [])

    def test_two_separate_bursts_give_two_alerts(self):
        records = flood(start=0.0) + flood(start=60.0)
        self.assertEqual(len(UdpFloodDetector().detect(records)), 2)

    def test_two_victims_give_two_alerts(self):
        records = flood(dst="192.168.1.5") + flood(dst="192.168.1.6")
        alerts = UdpFloodDetector().detect(records)
        self.assertEqual(sorted(a["dst_ip"] for a in alerts), ["192.168.1.5", "192.168.1.6"])

    def test_severity_grows_with_rate(self):
        slow = flood(n=150, gap=0.01)                   # about 100 packets/s
        fast = flood(n=4000, gap=0.0005)
        self.assertEqual(UdpFloodDetector().detect(slow)[0]["severity"], "low")
        self.assertEqual(UdpFloodDetector().detect(fast)[0]["severity"], "high")

    def test_empty_input(self):
        self.assertEqual(UdpFloodDetector().detect([]), [])

    def test_icmp_detector_does_not_react_to_udp(self):
        self.assertEqual(IcmpFloodDetector().detect(flood()), [])


class UdpFloodDetectorValidationTests(unittest.TestCase):

    def test_invalid_threshold_window_and_reply_ratio_are_rejected(self):
        for kwargs in ({"threshold": 0}, {"threshold": -5},
                       {"window_s": 0}, {"window_s": -0.1},
                       {"max_reply_ratio": -0.1}, {"max_reply_ratio": 1.1}):
            with self.subTest(kwargs=kwargs):
                with self.assertRaises(ValueError):
                    UdpFloodDetector(**kwargs)

    def test_valid_boundary_values_are_accepted(self):
        detector = UdpFloodDetector(threshold=1, window_s=0.1, max_reply_ratio=0)
        self.assertEqual(detector.max_reply_ratio, 0.0)
        detector = UdpFloodDetector(threshold=1, window_s=0.1, max_reply_ratio=1)
        self.assertEqual(detector.max_reply_ratio, 1.0)


class CliFloodValidationTests(unittest.TestCase):

    def test_invalid_flood_options_are_rejected(self):
        cases = (
            (["--icmp-flood-threshold", "0"],
             "--icmp-flood-threshold must be >= 1"),
            (["--icmp-flood-window", "0"],
             "--icmp-flood-window must be > 0"),
            (["--udp-flood-threshold", "0"],
             "--udp-flood-threshold must be >= 1"),
            (["--udp-flood-window", "-1"],
             "--udp-flood-window must be > 0"),
            (["--udp-flood-max-reply-ratio", "-0.1"],
             "--udp-flood-max-reply-ratio must be between 0 and 1"),
            (["--udp-flood-max-reply-ratio", "1.5"],
             "--udp-flood-max-reply-ratio must be between 0 and 1"),
        )
        for extra_args, expected_message in cases:
            with self.subTest(extra_args=extra_args):
                stderr = io.StringIO()
                with patch.object(sys, "argv", ["main.py", "--synthetic", *extra_args]), \
                        redirect_stderr(stderr):
                    with self.assertRaises(SystemExit) as context:
                        cli_main()
                self.assertEqual(context.exception.code, 2)
                self.assertIn(expected_message, stderr.getvalue())


class SynFloodDnsTests(unittest.TestCase):

    def test_tcp_dns_syn_flood_is_detected(self):
        records = [{
            "timestamp": i * 0.001, "src_ip": "10.0.0.9", "dst_ip": "192.0.2.53",
            "src_port": 30000 + i, "dst_port": 53, "protocol": "DNS",
            "length": 60, "tcp_flags": "S", "icmp_type": None,
        } for i in range(51)]
        alerts = AnomalyDetector().detect_syn_floods(records)
        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0]["type"], "syn_flood")
        self.assertEqual(alerts[0]["dst_port"], 53)


@unittest.skipUnless(HAVE_SCAPY, "scapy is not installed")
class RealPcapPathTests(unittest.TestCase):

    def test_pcap_file_with_udp_flood_and_normal_stream(self):
        from scapy.all import IP, UDP, Raw, wrpcap
        packets = []
        for i in range(600):                            # the flood
            p = IP(src="10.0.0.88", dst="192.168.1.5") / UDP(sport=53211, dport=9999) / Raw(b"x" * 100)
            p.time = 1000.0 + i * 0.004
            packets.append(p)
        for i in range(1500):                           # a normal two-way stream
            d = IP(src="203.0.113.50", dst="192.168.1.9") / UDP(sport=443, dport=51000) / Raw(b"y" * 100)
            d.time = 2000.0 + i / 150
            packets.append(d)
            if i % 3 == 2:
                a = IP(src="192.168.1.9", dst="203.0.113.50") / UDP(sport=51000, dport=443) / Raw(b"z" * 20)
                a.time = 2000.0 + i / 150 + 0.001
                packets.append(a)
        path = os.path.join(tempfile.mkdtemp(), "udp_flood.pcap")
        wrpcap(path, packets)

        records = capture_pcap_file(path)
        self.assertEqual({r["protocol"] for r in records}, {"UDP"})
        self.assertTrue(all(r["tcp_flags"] is None for r in records))
        alerts = UdpFloodDetector().detect(records)
        self.assertEqual([a["dst_ip"] for a in alerts], ["192.168.1.5"])

    @unittest.skipUnless(HAVE_SAVED_CAPTURES,
                         "saved capture .pcap files are not in this folder")
    def test_saved_attack_captures_raise_no_udp_alerts(self):
        """Your recorded Nmap, SYN flood and ICMP flood captures contain no UDP
        flood, so the new detector must stay silent on them."""
        for name in SAVED_CAPTURE_FILES:
            path = os.path.join(HERE, name)
            if not os.path.exists(path):
                continue
            alerts = UdpFloodDetector().detect(capture_pcap_file(path))
            self.assertEqual(alerts, [], name)


class SyntheticAndRegressionTests(unittest.TestCase):

    def test_synthetic_udp_flood_is_detected_with_full_precision_and_recall(self):
        records = generate_synthetic_traffic(60, inject_udp_flood=True, seed=5)
        alerts = UdpFloodDetector().detect(records)
        ev = evaluate_udp_flood(records, alerts)
        self.assertEqual((ev["precision"], ev["recall"]), (1.0, 1.0))
        self.assertEqual(ev["false_positives"], [])
        self.assertEqual(len(alerts), 1)         # the fast normal stream is NOT an alert

    def test_clean_synthetic_traffic_gives_no_udp_alerts(self):
        records = generate_synthetic_traffic(120, seed=5)
        self.assertEqual(UdpFloodDetector().detect(records), [])

    def test_normal_records_alone_give_no_alerts(self):
        records = generate_synthetic_traffic(120, inject_udp_flood=True, seed=5)
        normal = [r for r in records if not r["_is_attack"]]
        self.assertEqual(UdpFloodDetector().detect(normal), [])

    def test_original_results_unchanged(self):
        """Same seed, same two attacks: still the original 721 packets and
        exactly the original 2 alerts at precision and recall 1.0."""
        records = generate_synthetic_traffic(60, inject_port_scan=True,
                                             inject_syn_flood=True, seed=5)
        self.assertEqual(len(records), 721)
        result = run_analysis(records)
        self.assertEqual(sorted(a["type"] for a in result["alerts"]),
                         ["port_scan", "syn_flood"])
        ev = result["evaluation"]
        self.assertEqual((ev["port_scan"]["precision"], ev["port_scan"]["recall"]), (1.0, 1.0))
        self.assertEqual((ev["syn_flood"]["precision"], ev["syn_flood"]["recall"]), (1.0, 1.0))

    def test_turning_udp_on_does_not_change_the_other_attacks(self):
        base = generate_synthetic_traffic(60, inject_port_scan=True,
                                          inject_syn_flood=True,
                                          inject_icmp_flood=True, seed=5)
        withudp = generate_synthetic_traffic(60, inject_port_scan=True,
                                             inject_syn_flood=True,
                                             inject_icmp_flood=True,
                                             inject_udp_flood=True, seed=5)
        self.assertGreater(len(withudp), len(base))

        # Remove the UDP scenario (the flood and the normal stream from
        # 203.0.113.50); what is left must be exactly the traffic without it.
        # Timestamps depend on the wall clock, so compare relative times.
        kept = [r for r in withudp
                if r.get("_attack_type") != "udp_flood"
                and "203.0.113.50" not in (r["src_ip"], r["dst_ip"])]

        def shape(rs):
            t0 = min(r["timestamp"] for r in rs)
            return [(round(r["timestamp"] - t0, 4), r["src_ip"], r["dst_ip"],
                     r["dst_port"], r["protocol"]) for r in rs]
        self.assertEqual(shape(kept), shape(base))

    def test_all_four_attacks_together(self):
        records = generate_synthetic_traffic(60, inject_port_scan=True,
                                             inject_syn_flood=True,
                                             inject_icmp_flood=True,
                                             inject_udp_flood=True, seed=5)
        result = run_analysis(records)
        self.assertEqual(sorted(a["type"] for a in result["alerts"]),
                         ["icmp_flood", "port_scan", "syn_flood", "udp_flood"])
        ev = result["evaluation"]
        for name in ("port_scan", "syn_flood", "icmp_flood", "udp_flood"):
            self.assertEqual((ev[name]["precision"], ev[name]["recall"]), (1.0, 1.0), name)

    def test_threshold_options_reach_the_detector(self):
        records = generate_synthetic_traffic(60, inject_udp_flood=True, seed=5)
        quiet = run_analysis(records, udp_flood_threshold=100000)
        self.assertEqual([a for a in quiet["alerts"] if a["type"] == "udp_flood"], [])


if __name__ == "__main__":
    unittest.main(verbosity=2)
