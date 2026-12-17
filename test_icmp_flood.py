"""
test_icmp_flood.py
-------------------
Run with:   python3 test_icmp_flood.py

Checks that the ICMP flood detector fires on a flood, stays quiet on normal
pings and on echo replies, handles spoofed sources, reads real .pcap files,
and that the original two detectors still give the same results as before.
"""

import os
import tempfile
import unittest

from capture import capture_pcap_file, generate_synthetic_traffic
from detectors_extra import IcmpFloodDetector, evaluate_icmp_flood
from main import run_analysis

try:
    import scapy.all  # noqa: F401
    HAVE_SCAPY = True
except ImportError:
    HAVE_SCAPY = False


def icmp(ts, src, dst, icmp_type=8):
    return {"timestamp": ts, "src_ip": src, "dst_ip": dst, "src_port": None,
            "dst_port": None, "protocol": "ICMP", "length": 98,
            "tcp_flags": None, "icmp_type": icmp_type}


class IcmpFloodDetectorTests(unittest.TestCase):

    def test_flood_from_one_source_is_detected(self):
        records = [icmp(i * 0.004, "10.0.0.77", "192.168.1.5") for i in range(300)]
        alerts = IcmpFloodDetector().detect(records)
        self.assertEqual(len(alerts), 1)
        a = alerts[0]
        self.assertEqual(a["type"], "icmp_flood")
        self.assertEqual(a["dst_ip"], "192.168.1.5")
        self.assertEqual(a["src_ip"], "10.0.0.77")
        self.assertEqual(a["evidence"]["distinct_sources"], 1)
        self.assertFalse(a["evidence"]["likely_spoofed"])

    def test_normal_pings_are_not_flagged(self):
        records = [icmp(float(i), "192.168.1.10", "8.8.8.8") for i in range(120)]
        self.assertEqual(IcmpFloodDetector().detect(records), [])

    def test_echo_replies_are_ignored(self):
        replies = [icmp(i * 0.004, "192.168.1.5", "10.0.0.77", icmp_type=0)
                   for i in range(300)]
        self.assertEqual(IcmpFloodDetector().detect(replies), [])

    def test_flood_and_its_replies_give_one_alert_not_two(self):
        records = []
        for i in range(300):
            records.append(icmp(i * 0.004, "10.0.0.77", "192.168.1.5", 8))
            records.append(icmp(i * 0.004 + 0.0005, "192.168.1.5", "10.0.0.77", 0))
        alerts = IcmpFloodDetector().detect(records)
        self.assertEqual([a["dst_ip"] for a in alerts], ["192.168.1.5"])

    def test_spoofed_sources_are_detected_and_marked(self):
        records = [icmp(i * 0.004, f"172.16.{i // 250}.{i % 250 + 1}", "192.168.1.5")
                   for i in range(300)]
        alerts = IcmpFloodDetector().detect(records)
        self.assertEqual(len(alerts), 1)
        self.assertIsNone(alerts[0]["src_ip"])
        self.assertTrue(alerts[0]["evidence"]["likely_spoofed"])

    def test_two_separate_bursts_give_two_alerts(self):
        first = [icmp(i * 0.004, "10.0.0.77", "192.168.1.5") for i in range(300)]
        second = [icmp(30 + i * 0.004, "10.0.0.77", "192.168.1.5") for i in range(300)]
        self.assertEqual(len(IcmpFloodDetector().detect(first + second)), 2)

    def test_records_without_icmp_type_count_all_icmp(self):
        records = [icmp(i * 0.004, "10.0.0.77", "192.168.1.5", icmp_type=None)
                   for i in range(300)]
        self.assertEqual(len(IcmpFloodDetector().detect(records)), 1)

    def test_severity_grows_with_rate(self):
        slow = [icmp(i * 0.01, "10.0.0.77", "192.168.1.5") for i in range(150)]
        fast = [icmp(i * 0.0005, "10.0.0.77", "192.168.1.5") for i in range(2000)]
        self.assertEqual(IcmpFloodDetector().detect(slow)[0]["severity"], "low")
        self.assertEqual(IcmpFloodDetector().detect(fast)[0]["severity"], "high")


class IcmpFloodDetectorValidationTests(unittest.TestCase):

    def test_invalid_threshold_and_window_are_rejected(self):
        for kwargs in ({"threshold": 0}, {"threshold": -1},
                       {"window_s": 0}, {"window_s": -0.5}):
            with self.subTest(kwargs=kwargs):
                with self.assertRaises(ValueError):
                    IcmpFloodDetector(**kwargs)

    def test_valid_boundary_values_are_accepted(self):
        detector = IcmpFloodDetector(threshold=1, window_s=0.1)
        self.assertEqual(detector.threshold, 1)
        self.assertEqual(detector.window_s, 0.1)


@unittest.skipUnless(HAVE_SCAPY, "Scapy is required to build/read the test pcap file")
class RealPcapPathTest(unittest.TestCase):

    def test_pcap_file_with_echo_requests_and_replies(self):
        from scapy.all import IP, ICMP, wrpcap
        packets = []
        for i in range(300):
            req = IP(src="10.0.0.77", dst="192.168.1.5") / ICMP(type=8)
            req.time = 1000.0 + i * 0.004
            rep = IP(src="192.168.1.5", dst="10.0.0.77") / ICMP(type=0)
            rep.time = 1000.0 + i * 0.004 + 0.0005
            packets += [req, rep]
        path = os.path.join(tempfile.mkdtemp(), "icmp_flood.pcap")
        wrpcap(path, packets)

        records = capture_pcap_file(path)
        self.assertEqual(len(records), 600)
        self.assertEqual({r["icmp_type"] for r in records}, {0, 8})
        alerts = IcmpFloodDetector().detect(records)
        self.assertEqual([a["dst_ip"] for a in alerts], ["192.168.1.5"])


class SyntheticAndRegressionTests(unittest.TestCase):

    def test_synthetic_icmp_flood_is_detected_with_full_precision_and_recall(self):
        records = generate_synthetic_traffic(60, inject_icmp_flood=True, seed=5)
        alerts = IcmpFloodDetector().detect(records)
        ev = evaluate_icmp_flood(records, alerts)
        self.assertEqual((ev["precision"], ev["recall"]), (1.0, 1.0))
        self.assertEqual(ev["false_positives"], [])

    def test_clean_synthetic_traffic_gives_no_icmp_alerts(self):
        records = generate_synthetic_traffic(120, seed=5)
        self.assertEqual(IcmpFloodDetector().detect(records), [])

    def test_background_pings_alone_give_no_alerts(self):
        records = generate_synthetic_traffic(120, inject_icmp_flood=True, seed=5)
        background = [r for r in records if not r["_is_attack"]]
        self.assertEqual(IcmpFloodDetector().detect(background), [])

    def test_original_results_unchanged(self):
        """Same seed, same two attacks: still exactly the original 2 alerts
        at precision and recall 1.0. (721 packets is what seed 5 produces with
        the original code too, so it also proves the traffic did not change.)"""
        records = generate_synthetic_traffic(60, inject_port_scan=True,
                                             inject_syn_flood=True, seed=5)
        self.assertEqual(len(records), 721)
        result = run_analysis(records)
        self.assertEqual(sorted(a["type"] for a in result["alerts"]),
                         ["port_scan", "syn_flood"])
        ev = result["evaluation"]
        self.assertEqual((ev["port_scan"]["precision"], ev["port_scan"]["recall"]), (1.0, 1.0))
        self.assertEqual((ev["syn_flood"]["precision"], ev["syn_flood"]["recall"]), (1.0, 1.0))

    def test_all_three_attacks_together(self):
        records = generate_synthetic_traffic(60, inject_port_scan=True,
                                             inject_syn_flood=True,
                                             inject_icmp_flood=True, seed=5)
        result = run_analysis(records)
        self.assertEqual(sorted(a["type"] for a in result["alerts"]),
                         ["icmp_flood", "port_scan", "syn_flood"])


if __name__ == "__main__":
    unittest.main(verbosity=2)
