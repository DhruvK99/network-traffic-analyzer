"""Tests for regular TCP connection-start beaconing detection."""

import unittest

from capture import generate_synthetic_traffic
from detectors_extra import BeaconingDetector, evaluate_beaconing


SRC = "10.10.0.7"
DST = "203.0.113.80"
PORT = 8443


def syn(ts, src=SRC, dst=DST, dport=PORT, sport=40000, protocol="TCP", flags="S"):
    return {
        "timestamp": float(ts), "src_ip": src, "dst_ip": dst,
        "src_port": sport, "dst_port": dport, "protocol": protocol,
        "tcp_flags": flags, "length": 60,
    }


class BeaconingDetectorTests(unittest.TestCase):

    def test_fires_on_regular_connection_starts(self):
        times = [100.0 + i * 30.0 + (0.5 if i % 2 else -0.5) for i in range(12)]
        records = [syn(ts, sport=40000 + i) for i, ts in enumerate(times)]
        alerts = BeaconingDetector().detect(records)
        self.assertEqual(len(alerts), 1)
        alert = alerts[0]
        self.assertEqual(alert["type"], "beaconing")
        self.assertEqual(alert["src_ip"], SRC)
        self.assertEqual(alert["dst_ip"], DST)
        self.assertEqual(alert["evidence"]["connections"], 12)
        self.assertAlmostEqual(alert["evidence"]["mean_gap_s"], 30.0, delta=0.2)
        self.assertLess(alert["evidence"]["cv"], 0.1)

    def test_irregular_gaps_are_quiet(self):
        offsets = [0, 9, 31, 36, 92, 101, 175, 183, 250, 262, 400, 590]
        records = [syn(1000 + ts, sport=41000 + i) for i, ts in enumerate(offsets)]
        self.assertEqual(BeaconingDetector().detect(records), [])

    def test_fewer_than_eight_connections_are_quiet(self):
        records = [syn(i * 30, sport=42000 + i) for i in range(7)]
        self.assertEqual(BeaconingDetector().detect(records), [])

    def test_ntp_mdns_and_dns_like_udp_traffic_is_quiet(self):
        records = []
        for index in range(12):
            ts = index * 30.0
            for port, dst in ((123, "192.0.2.11"), (5353, "224.0.0.251"),
                              (53, "192.0.2.53")):
                records.append({
                    "timestamp": ts, "src_ip": SRC, "dst_ip": dst,
                    "src_port": 50000 + index, "dst_port": port,
                    "protocol": "UDP", "tcp_flags": None, "length": 80,
                })
        self.assertEqual(BeaconingDetector().detect(records), [])

    def test_mean_gap_under_five_seconds_is_quiet(self):
        records = [syn(i * 2.0, sport=43000 + i) for i in range(12)]
        self.assertEqual(BeaconingDetector().detect(records), [])

    def test_broadcast_multicast_and_allow_list_destinations_are_quiet(self):
        records = []
        for i in range(12):
            records.append(syn(i * 30, dst="255.255.255.255", sport=44000 + i))
            records.append(syn(i * 30, dst="224.0.0.1", sport=45000 + i))
            records.append(syn(i * 30, dst="203.0.113.50", sport=46000 + i))
        self.assertEqual(BeaconingDetector(allow_list={"203.0.113.50"}).detect(records), [])

    def test_synthetic_scenario_has_precision_and_recall_one(self):
        records = generate_synthetic_traffic(60, inject_beaconing=True, seed=5)
        detector_alerts = BeaconingDetector().detect(records)
        evaluation = evaluate_beaconing(records, detector_alerts)
        self.assertEqual((evaluation["precision"], evaluation["recall"]), (1.0, 1.0))
        self.assertEqual(evaluation["false_positives"], [])
        self.assertEqual(evaluation["false_negatives"], [])


if __name__ == "__main__":
    unittest.main()
