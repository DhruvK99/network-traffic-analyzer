"""Tests for the failed-SYN horizontal scan detector."""

import unittest

from capture import generate_synthetic_traffic
from detectors_extra import HorizontalScanDetector, evaluate_horizontal_scan


SRC = "10.0.0.99"


def syn(ts, src=SRC, dst="203.0.113.1", sport=40000, dport=3389, flags="S"):
    return {
        "timestamp": float(ts), "src_ip": src, "dst_ip": dst,
        "src_port": sport, "dst_port": dport, "protocol": "TCP",
        "length": 60, "tcp_flags": flags,
    }


class HorizontalScanDetectorTests(unittest.TestCase):

    def test_fires_on_injected_horizontal_scan_scenario(self):
        records = generate_synthetic_traffic(60, inject_horizontal_scan=True, seed=5)
        alerts = HorizontalScanDetector().detect(records)
        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0]["type"], "horizontal_scan")
        self.assertEqual(alerts[0]["src_ip"], SRC)
        self.assertEqual(alerts[0]["evidence"]["dst_port"], 3389)
        self.assertEqual(alerts[0]["evidence"]["distinct_destinations"], 20)
        evaluation = evaluate_horizontal_scan(records, alerts)
        self.assertEqual((evaluation["precision"], evaluation["recall"]), (1.0, 1.0))
        self.assertEqual(evaluation["false_positives"], [])

    def test_syns_with_syn_ack_replies_are_not_failed_attempts(self):
        records = []
        for i in range(25):
            dst = f"203.0.113.{i + 1}"
            sport = 40000 + i
            ts = i * 0.1
            records.append(syn(ts, dst=dst, sport=sport))
            records.append(syn(ts + 0.05, src=dst, dst=SRC, sport=3389,
                               dport=sport, flags="SA"))
        self.assertEqual(HorizontalScanDetector().detect(records), [])

    def test_40_distinct_https_servers_are_ignored(self):
        records = [syn(i * 0.05, dst=f"198.51.100.{i + 1}",
                       sport=40000 + i, dport=443) for i in range(40)]
        self.assertEqual(HorizontalScanDetector().detect(records), [])

    def test_one_host_with_many_destination_ports_is_not_horizontal_scan(self):
        records = [syn(i * 0.02, dst="203.0.113.50", sport=40000 + i,
                       dport=10000 + i) for i in range(40)]
        self.assertEqual(HorizontalScanDetector().detect(records), [])

    def test_synthetic_baseline_and_horizontal_scenarios_evaluate_separately(self):
        records = generate_synthetic_traffic(60, inject_baseline_anomaly=True,
                                             inject_horizontal_scan=True, seed=5)
        alerts = HorizontalScanDetector().detect(records)
        evaluation = evaluate_horizontal_scan(records, alerts)
        self.assertEqual(evaluation["precision"], 1.0)
        self.assertEqual(evaluation["recall"], 1.0)
        self.assertEqual(evaluation["false_positives"], [])
        self.assertTrue(evaluation["excluded_other_attack_sources"])


if __name__ == "__main__":
    unittest.main()
