"""Tests for the statistical per-host behavioural baseline detector.

Run with: python3 -m unittest -v test_baseline.py
"""
import unittest

from capture import generate_synthetic_traffic
from detectors_extra import StatisticalBaselineDetector, evaluate_baseline_anomaly
from main import run_analysis


HOST = "192.0.2.10"
NORMAL_DST = "203.0.113.10"


def packet(ts, src=HOST, dst=NORMAL_DST, port=443, flags="A", protocol="TCP"):
    return {
        "timestamp": float(ts), "src_ip": src, "dst_ip": dst,
        "src_port": 51000, "dst_port": port, "protocol": protocol,
        "length": 900, "tcp_flags": flags,
    }


def steady_traffic(start=0, end=20, src=HOST):
    return [packet(ts, src=src) for ts in range(start, end)]


def add_measure_jump(records, bucket, measure, n=15, src=HOST):
    """Add a bucket that changes just one of the three measured features."""
    if measure == "syn_attempts":
        records.extend(packet(bucket + i * 0.001, src=src, flags="S") for i in range(n))
    # Port and IP sweeps use UDP probes: they are initiated by the host (a TCP
    # packet carrying ACK is a reply or established-connection data and is not
    # counted as a probe) and they leave the SYN measure untouched.
    elif measure == "distinct_dst_ports":
        records.extend(packet(bucket + i * 0.001, src=src, port=2000 + i,
                              flags=None, protocol="UDP") for i in range(n))
    elif measure == "distinct_dst_ips":
        records.extend(packet(bucket + i * 0.001, src=src, dst=f"198.51.100.{i + 1}",
                              flags=None, protocol="UDP") for i in range(n))
    else:
        raise ValueError(measure)


class StatisticalBaselineDetectorTests(unittest.TestCase):

    def test_steady_traffic_produces_no_alerts(self):
        self.assertEqual(StatisticalBaselineDetector().detect(steady_traffic(0, 40)), [])

    def test_sustained_jump_in_each_measure_gives_exactly_one_alert(self):
        for measure in ("syn_attempts", "distinct_dst_ports", "distinct_dst_ips"):
            with self.subTest(measure=measure):
                records = steady_traffic(0, 21)
                add_measure_jump(records, 21, measure)
                add_measure_jump(records, 22, measure)
                add_measure_jump(records, 23, measure)
                alerts = StatisticalBaselineDetector().detect(records)
                self.assertEqual(len(alerts), 1)
                alert = alerts[0]
                self.assertEqual(alert["type"], "baseline_anomaly")
                self.assertEqual(alert["src_ip"], HOST)
                self.assertIn(measure, alert["evidence"]["anomalous_measures"])
                self.assertGreaterEqual(alert["evidence"]["consecutive_buckets"], 2)
                detail = alert["evidence"]["measure_details"][measure]
                self.assertIn("observed", detail)
                self.assertIn("expected", detail)
                self.assertIn("deviation_stddev", detail)

    def test_single_one_bucket_spike_does_not_alert(self):
        records = steady_traffic(0, 21)
        add_measure_jump(records, 21, "distinct_dst_ips")
        records.extend(steady_traffic(22, 27))
        self.assertEqual(StatisticalBaselineDetector().detect(records), [])

    def test_warmup_period_never_alerts(self):
        records = steady_traffic(0, 5)
        add_measure_jump(records, 5, "syn_attempts")
        add_measure_jump(records, 6, "syn_attempts")
        records.extend(steady_traffic(7, 25))
        self.assertEqual(StatisticalBaselineDetector().detect(records), [])

    def test_always_busy_but_steady_host_does_not_alert(self):
        records = []
        # Every second, same 15 destination ports and 12 destination IPs;
        # repeat packet volume without increasing those behaviour measures.
        for second in range(35):
            for i in range(15):
                records.append(packet(second + i * 0.001,
                                      dst=f"198.51.100.{i % 12 + 1}",
                                      port=3000 + i, flags=None, protocol="UDP"))
                records.append(packet(second + i * 0.001 + 0.0004,
                                      dst=f"198.51.100.{i % 12 + 1}",
                                      port=3000 + i, flags="PA"))
        self.assertEqual(StatisticalBaselineDetector().detect(records), [])

    def test_large_file_transfer_on_one_long_connection_does_not_alert(self):
        records = [packet(0, flags="S")]
        # Many data packets, but still just one destination/port and one SYN.
        for i in range(1, 2500):
            records.append(packet(i * 0.01, flags="PA"))
        self.assertEqual(StatisticalBaselineDetector().detect(records), [])

    def test_baseline_is_frozen_during_long_episode_and_alert_is_not_repeated(self):
        records = steady_traffic(0, 21)
        for bucket in range(21, 31):
            add_measure_jump(records, bucket, "distinct_dst_ips")
        alerts = StatisticalBaselineDetector().detect(records)
        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0]["evidence"]["consecutive_buckets"], 2)
        # The stable destination-IP baseline has near-zero variance, so this
        # 14-count increase also clears the >10-standard-deviation severity rule.
        self.assertEqual(alerts[0]["severity"], "high")

    def test_a_long_episode_does_not_train_the_next_episode_as_normal(self):
        records = steady_traffic(0, 21)
        # Long enough that an unfrozen alpha=0.1 mean would drift close to the
        # unusual value and suppress a later repeat of the same behaviour.
        for bucket in range(21, 66):
            add_measure_jump(records, bucket, "distinct_dst_ips")
        records.extend(steady_traffic(66, 70))
        for bucket in range(70, 73):
            add_measure_jump(records, bucket, "distinct_dst_ips")

        alerts = StatisticalBaselineDetector().detect(records)
        # One alert for the long first episode, then one for the separate episode.
        self.assertEqual(len(alerts), 2)
        self.assertEqual(alerts[0]["window_start"], 21.0)
        self.assertEqual(alerts[1]["window_start"], 70.0)

    def test_allow_listed_host_never_alerts(self):
        records = steady_traffic(0, 21)
        for bucket in range(21, 28):
            add_measure_jump(records, bucket, "syn_attempts")
        detector = StatisticalBaselineDetector(allow_list={HOST})
        self.assertEqual(detector.detect(records), [])

    def test_synthetic_scenario_has_perfect_metrics_and_no_existing_detector_fires(self):
        records = generate_synthetic_traffic(
            60, inject_baseline_anomaly=True, seed=5
        )
        result = run_analysis(records)
        baseline_alerts = [a for a in result["alerts"] if a["type"] == "baseline_anomaly"]
        existing_alerts = [a for a in result["alerts"] if a["type"] != "baseline_anomaly"]
        evaluation = evaluate_baseline_anomaly(records, result["alerts"])

        self.assertEqual(len(baseline_alerts), 1)
        self.assertEqual((evaluation["precision"], evaluation["recall"]), (1.0, 1.0))
        self.assertEqual(existing_alerts, [])
        self.assertEqual({r["dst_port"] for r in records
                          if r.get("_attack_type") == "baseline_anomaly"}, {445})
        self.assertEqual(len({r["dst_ip"] for r in records
                              if r.get("_attack_type") == "baseline_anomaly"}), 15)

    def test_baseline_injection_does_not_change_existing_seeded_traffic(self):
        original = generate_synthetic_traffic(60, seed=5)
        injected = generate_synthetic_traffic(60, inject_baseline_anomaly=True, seed=5)
        base_only = [r for r in injected if r.get("_attack_type") != "baseline_anomaly"]
        # The generator's absolute epoch origin is time.time()-duration, so
        # compare the deterministic relative timestamps and packet fields.
        def normalise(records):
            origin = records[0]["timestamp"]
            return [dict(r, timestamp=round(r["timestamp"] - origin, 6)) for r in records]
        self.assertEqual(normalise(base_only), normalise(original))

    # ---- Added when merging into the UDP version (v5) -------------------------

    def test_server_replying_to_many_clients_does_not_alert(self):
        """A busy server answers 30 parallel browsers: packets to 30 different
        ephemeral ports, but all of them replies (ACK set), none initiated."""
        server = "93.184.216.34"
        records = steady_traffic(0, 21, src=server)
        for bucket in range(21, 26):
            for i in range(30):
                records.append(packet(bucket + i * 0.001, src=server, dst="192.168.1.10",
                                      port=41000 + i, flags="PA"))
        self.assertEqual(StatisticalBaselineDetector().detect(records), [])

    def test_probe_flags_without_ack_still_count(self):
        """Bare SYN, FIN-only and NULL probes are initiated traffic; they must
        still be counted as destination diversity."""
        for flags in ("S", "F", ""):
            with self.subTest(flags=flags):
                records = steady_traffic(0, 21)
                for bucket in (21, 22, 23):
                    records.extend(packet(bucket + i * 0.001, dst=f"198.51.100.{i + 1}",
                                          port=445, flags=flags) for i in range(15))
                alerts = StatisticalBaselineDetector().detect(records)
                self.assertEqual(len(alerts), 1)
                self.assertIn("distinct_dst_ips", alerts[0]["evidence"]["anomalous_measures"])

    def test_syn_burst_to_a_port_labelled_http_is_detected(self):
        """capture.py labels port-80 traffic 'HTTP', so the SYN count must not
        only accept the label 'TCP'."""
        records = steady_traffic(0, 21)
        for bucket in (21, 22, 23):
            records.extend(packet(bucket + i * 0.001, port=80, flags="S", protocol="HTTP")
                           for i in range(40))
        alerts = StatisticalBaselineDetector().detect(records)
        self.assertEqual(len(alerts), 1)
        self.assertIn("syn_attempts", alerts[0]["evidence"]["anomalous_measures"])

    def test_icmp_echo_replies_are_not_destination_diversity(self):
        """A host answering pings from many sources is replying, not probing."""
        records = steady_traffic(0, 21)
        for bucket in range(21, 26):
            records.extend({"timestamp": bucket + i * 0.001, "src_ip": HOST,
                            "dst_ip": f"198.51.100.{i + 1}", "src_port": None,
                            "dst_port": None, "protocol": "ICMP", "length": 98,
                            "tcp_flags": None, "icmp_type": 0} for i in range(15))
        self.assertEqual(StatisticalBaselineDetector().detect(records), [])

    def test_all_five_attack_types_together(self):
        """Port scan, SYN flood, ICMP flood, UDP flood and the baseline scenario
        in one capture: five alerts, each at precision and recall 1.0."""
        records = generate_synthetic_traffic(
            60, inject_port_scan=True, inject_syn_flood=True, inject_icmp_flood=True,
            inject_udp_flood=True, inject_baseline_anomaly=True, seed=5)
        result = run_analysis(records)
        self.assertEqual(sorted(a["type"] for a in result["alerts"]),
                         ["baseline_anomaly", "icmp_flood", "port_scan",
                          "syn_flood", "udp_flood"])
        for name, ev in result["evaluation"].items():
            self.assertEqual((ev["precision"], ev["recall"]), (1.0, 1.0), name)

    def test_existing_seed_five_regression_still_has_721_packets_and_two_alerts(self):
        records = generate_synthetic_traffic(
            60, inject_port_scan=True, inject_syn_flood=True, seed=5
        )
        self.assertEqual(len(records), 721)
        result = run_analysis(records)
        self.assertEqual(sorted(a["type"] for a in result["alerts"]),
                         ["port_scan", "syn_flood"])


if __name__ == "__main__":
    unittest.main(verbosity=2)
