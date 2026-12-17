"""Tests for alert-to-incident correlation."""

import unittest

from correlator import correlate


class CorrelatorTests(unittest.TestCase):

    def test_port_scan_then_brute_force_escalates_severity(self):
        alerts = [
            {"type": "port_scan", "src_ip": "10.0.0.66", "dst_ip": "192.0.2.2",
             "window_start": 1.0, "window_end": 4.0},
            {"type": "brute_force", "src_ip": "10.0.0.66", "dst_ip": "192.0.2.2",
             "window_start": 10.0, "window_end": 12.0, "severity": "medium"},
        ]
        incidents = correlate(alerts)
        self.assertEqual(len(incidents), 1)
        incident = incidents[0]
        self.assertEqual(incident["alert_indices"], [0, 1])
        self.assertEqual(incident["alert_types"], ["port_scan", "brute_force"])
        self.assertEqual(incident["severity"], "high")
        self.assertIn("10.0.0.66", incident["entities"])
        self.assertTrue(incident["summary"].endswith("."))

    def test_two_unrelated_sources_produce_two_incidents(self):
        alerts = [
            {"type": "port_scan", "src_ip": "10.0.0.1", "dst_ip": "192.0.2.1",
             "window_start": 1, "window_end": 2},
            {"type": "brute_force", "src_ip": "10.0.0.2", "dst_ip": "192.0.2.2",
             "window_start": 1, "window_end": 2, "severity": "low"},
        ]
        self.assertEqual(len(correlate(alerts)), 2)

    def test_alerts_more_than_gap_apart_stay_separate(self):
        alerts = [
            {"type": "port_scan", "src_ip": "10.0.0.1", "dst_ip": "192.0.2.1",
             "window_start": 0, "window_end": 1},
            {"type": "brute_force", "src_ip": "10.0.0.1", "dst_ip": "192.0.2.2",
             "window_start": 10, "window_end": 11, "severity": "medium"},
        ]
        self.assertEqual(len(correlate(alerts, gap_s=5)), 2)

    def test_chained_links_merge_transitively(self):
        alerts = [
            {"type": "port_scan", "src_ip": "10.0.0.1", "dst_ip": "10.0.0.2",
             "window_start": 0, "window_end": 1},
            {"type": "brute_force", "src_ip": "10.0.0.2", "dst_ip": "10.0.0.3",
             "window_start": 5, "window_end": 6, "severity": "low"},
            {"type": "horizontal_scan", "src_ip": "10.0.0.3", "dst_ip": None,
             "window_start": 10, "window_end": 11, "severity": "low"},
        ]
        incidents = correlate(alerts, gap_s=5)
        self.assertEqual(len(incidents), 1)
        self.assertEqual(incidents[0]["alert_indices"], [0, 1, 2])
        self.assertEqual(incidents[0]["alert_types"],
                         ["port_scan", "brute_force", "horizontal_scan"])
        self.assertEqual(incidents[0]["severity"], "medium")

    def test_spoofed_source_floods_link_by_destination(self):
        alerts = [
            {"type": "syn_flood", "src_ip": None, "dst_ip": "192.0.2.8",
             "window_start": 0, "window_end": 1},
            {"type": "icmp_flood", "src_ip": None, "dst_ip": "192.0.2.8",
             "window_start": 2, "window_end": 3, "severity": "high"},
        ]
        incidents = correlate(alerts, gap_s=5)
        self.assertEqual(len(incidents), 1)
        self.assertEqual(incidents[0]["entities"], ["192.0.2.8"])

    def test_empty_alert_list(self):
        self.assertEqual(correlate([]), [])


if __name__ == "__main__":
    unittest.main()
