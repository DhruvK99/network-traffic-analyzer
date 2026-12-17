"""Tests for rolling-buffer analysis and pcap replay helpers."""

import json
import os
import stat
import tempfile
import threading
import time
import unittest

from capture import generate_synthetic_traffic
from main import run_analysis
from realtime import RollingAnalyzer, RollingPacketBuffer, replay_records


class RealtimeTests(unittest.TestCase):

    def test_buffer_trims_records_older_than_window(self):
        buffer = RollingPacketBuffer(buffer_seconds=10, clock=lambda: 100.0)
        buffer.append({"timestamp": 90.0, "src_ip": "a"})
        buffer.append({"timestamp": 95.0, "src_ip": "b"})
        buffer.append({"timestamp": 101.0, "src_ip": "c"})
        self.assertEqual([r["src_ip"] for r in buffer.snapshot()], ["b", "c"])

    def test_repeated_alerts_are_deduplicated_across_analyses(self):
        alert = {"type": "port_scan", "src_ip": "10.0.0.1", "dst_ip": None,
                 "window_start": 10.12345, "window_end": 12.0, "severity": "low"}

        def repeated_analysis(records):
            return {"summary": {"total_packets": len(records)}, "alerts": [dict(alert)], "incidents": []}

        with tempfile.TemporaryDirectory() as temp_dir:
            output = os.path.join(temp_dir, "analysis_result.json")
            analyzer = RollingAnalyzer(repeated_analysis, output_path=output, buffer_seconds=120)
            analyzer.ingest({"timestamp": time.time(), "src_ip": "10.0.0.1"})
            first = analyzer.analyze_once()
            second = analyzer.analyze_once()
            self.assertEqual(len(first["alerts"]), 1)
            self.assertEqual(len(second["alerts"]), 1)
            self.assertEqual(second["alerts"][0]["type"], "port_scan")
            with open(output, encoding="utf-8") as stream:
                self.assertTrue(json.load(stream)["live"])

    def test_ongoing_sliding_alert_updates_one_cumulative_alert(self):
        calls = {"count": 0}

        def sliding_analysis(records):
            calls["count"] += 1
            start = 995.0 + calls["count"]
            alert = {"type": "syn_flood", "src_ip": None, "dst_ip": "192.0.2.5",
                     "dst_port": 80, "window_start": start,
                     "window_end": start + 2.0, "severity": "low"}
            return {"summary": {"total_packets": len(records)},
                    "alerts": [dict(alert)], "incidents": []}

        with tempfile.TemporaryDirectory() as temp_dir:
            output = os.path.join(temp_dir, "analysis_result.json")
            analyzer = RollingAnalyzer(sliding_analysis, output_path=output,
                                       buffer_seconds=120)
            analyzer.ingest({"timestamp": time.time(), "src_ip": "10.0.0.9"})
            results = [analyzer.analyze_once() for _ in range(4)]
            for result in results:
                self.assertEqual(len(result["alerts"]), 1)
            self.assertEqual(results[-1]["alerts"][0]["window_end"], 1001.0)
            self.assertEqual(results[-1]["session"]["alert_count"], 1)
            with open(output, encoding="utf-8") as stream:
                saved = json.load(stream)
            self.assertEqual(len(saved["alerts"]), 1)

    def test_atomic_output_remains_valid_json_during_repeated_updates(self):
        def analysis(records):
            return {"summary": {"total_packets": len(records)}, "alerts": [], "incidents": []}

        with tempfile.TemporaryDirectory() as temp_dir:
            output = os.path.join(temp_dir, "analysis_result.json")
            analyzer = RollingAnalyzer(analysis, output_path=output, buffer_seconds=120)
            analyzer.ingest({"timestamp": time.time(), "src_ip": "10.0.0.1"})
            analyzer.analyze_once()
            writer_done = threading.Event()
            writer_errors = []

            def writer():
                try:
                    for _ in range(30):
                        analyzer.analyze_once()
                        time.sleep(0.001)
                except Exception as exc:  # pragma: no cover - assertion path
                    writer_errors.append(exc)
                finally:
                    writer_done.set()

            thread = threading.Thread(target=writer)
            thread.start()
            read_count = 0
            while not writer_done.is_set():
                with open(output, encoding="utf-8") as stream:
                    parsed = json.load(stream)
                self.assertIs(parsed["live"], True)
                read_count += 1
            thread.join()
            self.assertFalse(writer_errors)
            with open(output, encoding="utf-8") as stream:
                self.assertIs(json.load(stream)["live"], True)
            self.assertGreater(read_count, 0)
            self.assertFalse(any(name.endswith(".tmp") for name in os.listdir(temp_dir)))


    def test_session_totals_accumulate_even_after_records_leave_buffer(self):
        def analysis(records):
            return {
                "summary": {"total_packets": len(records), "total_bytes": sum(r.get("length", 0) for r in records)},
                "alerts": [], "incidents": [],
            }

        with tempfile.TemporaryDirectory() as temp_dir:
            output = os.path.join(temp_dir, "analysis_result.json")
            analyzer = RollingAnalyzer(analysis, output_path=output, buffer_seconds=10,
                                       clock=lambda: 100.0)
            analyzer.ingest({"timestamp": 80.0, "length": 100, "protocol": "TCP"})
            analyzer.ingest({"timestamp": 95.0, "length": 200, "protocol": "UDP"})
            analyzer.ingest({"timestamp": 101.0, "length": 300, "protocol": "TCP"})
            result = analyzer.analyze_once()

            # Only the latter two packets are in the buffer, but session totals
            # must include all three packets and all 600 bytes.
            self.assertEqual(result["summary"]["total_packets"], 2)
            self.assertEqual(result["session"]["total_packets"], 3)
            self.assertEqual(result["session"]["total_bytes"], 600)
            self.assertEqual(result["session"]["protocol_packet_counts"], {"TCP": 2, "UDP": 1})
            self.assertEqual(result["session"]["alert_count"], 0)
            self.assertEqual(result["session"]["incident_count"], 0)
            self.assertTrue(result["session"]["id"])

    def test_session_alert_history_keeps_new_alerts_without_repeating_existing(self):
        first_alert = {"type": "port_scan", "src_ip": "10.0.0.1", "dst_ip": None,
                       "window_start": 10.0, "window_end": 12.0, "severity": "low"}
        second_alert = {"type": "beaconing", "src_ip": "10.0.0.2", "dst_ip": "203.0.113.4",
                        "window_start": 20.0, "window_end": 40.0, "severity": "medium"}
        call_count = {"value": 0}

        def analysis(records):
            call_count["value"] += 1
            alerts = [dict(first_alert)]
            if call_count["value"] > 1:
                alerts.append(dict(second_alert))
            return {"summary": {"total_packets": len(records)}, "alerts": alerts, "incidents": []}

        with tempfile.TemporaryDirectory() as temp_dir:
            analyzer = RollingAnalyzer(analysis, output_path=os.path.join(temp_dir, "result.json"))
            analyzer.ingest({"timestamp": time.time(), "length": 60})
            first = analyzer.analyze_once()
            second = analyzer.analyze_once()
            self.assertEqual([a["type"] for a in first["alerts"]], ["port_scan"])
            self.assertEqual([a["type"] for a in second["alerts"]], ["port_scan", "beaconing"])
            self.assertEqual(first["session"]["id"], second["session"]["id"])
            self.assertEqual(second["session"]["alert_count"], 2)

    @unittest.skipUnless(os.name == "posix", "POSIX file permission modes only")
    def test_atomic_output_permissions_allow_dashboard_read_access(self):
        def analysis(records):
            return {"summary": {"total_packets": len(records)}, "alerts": [], "incidents": []}

        with tempfile.TemporaryDirectory() as temp_dir:
            output = os.path.join(temp_dir, "analysis_result.json")
            analyzer = RollingAnalyzer(analysis, output_path=output)
            analyzer.ingest({"timestamp": time.time(), "length": 60})
            analyzer.analyze_once()
            mode = stat.S_IMODE(os.stat(output).st_mode)
            self.assertEqual(mode, 0o644)
            with open(output, encoding="utf-8") as stream:
                self.assertTrue(json.load(stream)["live"])

    def test_port_scan_in_replayed_injected_stream_appears_in_output(self):
        records = generate_synthetic_traffic(duration_seconds=20, inject_port_scan=True, seed=5)
        base = time.time() - 10.0
        with tempfile.TemporaryDirectory() as temp_dir:
            output = os.path.join(temp_dir, "analysis_result.json")
            analyzer = RollingAnalyzer(run_analysis, output_path=output, buffer_seconds=120,
                                       interval_seconds=100)
            # Fake timing functions make replay deterministic and avoid delays;
            # replay_records still maps each packet onto a scaled wall-clock timeline.
            replayed = replay_records(
                records, analyzer.ingest, speed=5,
                sleep_fn=lambda _delay: None,
                wall_clock=lambda: base,
                monotonic_clock=lambda: 0.0,
            )
            self.assertGreater(replayed, 0)
            result = analyzer.analyze_once()
            self.assertTrue(result["live"])
            self.assertTrue(any(alert["type"] == "port_scan" for alert in result["alerts"]))
            with open(output, encoding="utf-8") as stream:
                saved = json.load(stream)
            self.assertTrue(any(alert["type"] == "port_scan" for alert in saved["alerts"]))


if __name__ == "__main__":
    unittest.main()
