"""Tests for the login-service brute-force detector."""

import unittest

from capture import generate_synthetic_traffic
from detectors_extra import BruteForceDetector, evaluate_brute_force


SRC = "10.0.0.90"
DST = "192.0.2.10"


def syn(ts, src=SRC, dst=DST, sport=40000, dport=22, flags="S", protocol="TCP"):
    return {
        "timestamp": float(ts), "src_ip": src, "dst_ip": dst,
        "src_port": sport, "dst_port": dport, "protocol": protocol,
        "length": 60, "tcp_flags": flags,
    }


class BruteForceDetectorTests(unittest.TestCase):

    def test_fires_on_60_attempts_to_ssh(self):
        records = [syn(i * (20.0 / 60.0), sport=40000 + i) for i in range(60)]
        alerts = BruteForceDetector().detect(records)
        self.assertEqual(len(alerts), 1)
        alert = alerts[0]
        self.assertEqual(alert["type"], "brute_force")
        self.assertEqual(alert["src_ip"], SRC)
        self.assertEqual(alert["dst_ip"], DST)
        self.assertEqual(alert["evidence"]["dst_port"], 22)
        self.assertEqual(alert["evidence"]["service"], "SSH")
        self.assertEqual(alert["evidence"]["peak_attempts_in_window"], 60)
        self.assertEqual(alert["evidence"]["total_attempts"], 60)
        self.assertEqual(alert["severity"], "high")

    def test_three_ssh_connections_are_quiet(self):
        records = [syn(i * 5, src="192.168.1.11", sport=51000 + i) for i in range(3)]
        self.assertEqual(BruteForceDetector().detect(records), [])

    def test_100_https_connections_are_quiet(self):
        records = [syn(i * 0.01, src="192.168.1.12", dst=f"198.18.0.{i + 1}",
                       sport=51000 + i, dport=443) for i in range(100)]
        self.assertEqual(BruteForceDetector().detect(records), [])

    def test_retransmitted_syns_from_same_source_port_count_once(self):
        records = [syn(i * 0.01, sport=51000) for i in range(50)]
        self.assertEqual(BruteForceDetector().detect(records), [])

    def test_two_targets_produce_two_alerts(self):
        records = []
        for target_index, target in enumerate(("192.0.2.10", "192.0.2.11")):
            records.extend(
                syn(i * 0.2, dst=target, sport=40000 + target_index * 100 + i)
                for i in range(12)
            )
        alerts = BruteForceDetector().detect(records)
        self.assertEqual(len(alerts), 2)
        self.assertEqual({alert["dst_ip"] for alert in alerts}, {"192.0.2.10", "192.0.2.11"})

    def test_port_scan_across_many_ports_is_not_brute_force(self):
        records = [syn(i * 0.02, sport=40000 + i, dport=port)
                   for i, port in enumerate(range(1, 120))]
        self.assertEqual(BruteForceDetector().detect(records), [])

    def test_synthetic_scenario_has_precision_and_recall_one(self):
        records = generate_synthetic_traffic(60, inject_brute_force=True, seed=5)
        alerts = BruteForceDetector().detect(records)
        evaluation = evaluate_brute_force(records, alerts)
        self.assertEqual((evaluation["precision"], evaluation["recall"]), (1.0, 1.0))
        self.assertEqual(evaluation["false_positives"], [])
        self.assertEqual(evaluation["false_negatives"], [])


if __name__ == "__main__":
    unittest.main()
