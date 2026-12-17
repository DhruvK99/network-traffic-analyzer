"""IPv6 packet parsing and detector regression tests.

Most detectors intentionally work with IP addresses as strings; these tests
ensure native IPv6 records flow through the same detection pipeline as IPv4.
The packet/pcap parser test is skipped when Scapy is unavailable.
"""

import os
import tempfile
import unittest

from capture import _parse_scapy_packet, capture_pcap_file
from correlator import correlate
from detector import AnomalyDetector
from detectors_extra import (
    BeaconingDetector,
    BruteForceDetector,
    HorizontalScanDetector,
    IcmpFloodDetector,
    StatisticalBaselineDetector,
    UdpFloodDetector,
)
from main import run_analysis

try:
    from scapy.all import IPv6, TCP, UDP, ICMPv6EchoRequest, ICMPv6EchoReply, wrpcap
    HAVE_SCAPY = True
except ImportError:  # pragma: no cover - depends on local install
    HAVE_SCAPY = False

SRC = "2001:db8::1"
DST = "2001:db8::2"


def tcp_syn(ts, src=SRC, dst=DST, sport=40000, dport=443, flags="S"):
    return {
        "timestamp": float(ts), "src_ip": src, "dst_ip": dst,
        "src_port": sport, "dst_port": dport, "protocol": "TCP",
        "length": 60, "tcp_flags": flags, "icmp_type": None,
    }


def udp_packet(ts, src=SRC, dst=DST, sport=53000, dport=9999, length=512):
    return {
        "timestamp": float(ts), "src_ip": src, "dst_ip": dst,
        "src_port": sport, "dst_port": dport, "protocol": "UDP",
        "length": length, "tcp_flags": None, "icmp_type": None,
    }


class IPv6DetectorTests(unittest.TestCase):

    def test_port_scan_detector_handles_ipv6_addresses(self):
        records = [tcp_syn(i * 0.02, sport=40000 + i, dport=1000 + i)
                   for i in range(21)]
        alerts = AnomalyDetector().detect_port_scans(records)
        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0]["src_ip"], SRC)

    def test_syn_flood_detector_handles_ipv6_sources_and_destination(self):
        records = [tcp_syn(i * 0.003, src=f"2001:db8::{i + 10}", dst=DST,
                           sport=30000 + i, dport=80)
                   for i in range(51)]
        alerts = AnomalyDetector().detect_syn_floods(records)
        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0]["dst_ip"], DST)
        self.assertEqual(alerts[0]["dst_port"], 80)

    def test_icmpv6_echo_requests_trigger_icmp_flood_detector(self):
        records = [
            {"timestamp": i * 0.01, "src_ip": SRC, "dst_ip": DST,
             "src_port": None, "dst_port": None, "protocol": "ICMPv6",
             "length": 86, "tcp_flags": None, "icmp_type": 128}
            for i in range(101)
        ]
        # Echo replies use type 129 and should not be counted as requests.
        records.extend(
            {"timestamp": i * 0.01, "src_ip": DST, "dst_ip": SRC,
             "src_port": None, "dst_port": None, "protocol": "ICMPv6",
             "length": 86, "tcp_flags": None, "icmp_type": 129}
            for i in range(200)
        )
        alerts = IcmpFloodDetector().detect(records)
        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0]["dst_ip"], DST)

    def test_udp_flood_detector_handles_ipv6_addresses(self):
        records = [udp_packet(i * 0.004) for i in range(101)]
        alerts = UdpFloodDetector().detect(records)
        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0]["dst_ip"], DST)

    def test_brute_force_detector_handles_ipv6_addresses(self):
        records = [tcp_syn(i * 0.2, sport=41000 + i, dport=22)
                   for i in range(12)]
        alerts = BruteForceDetector().detect(records)
        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0]["src_ip"], SRC)
        self.assertEqual(alerts[0]["dst_ip"], DST)

    def test_horizontal_scan_detector_handles_ipv6_destinations(self):
        records = [tcp_syn(i * 0.1, dst=f"2001:db8::{i + 10}",
                           sport=42000 + i, dport=3389)
                   for i in range(15)]
        alerts = HorizontalScanDetector().detect(records)
        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0]["src_ip"], SRC)
        self.assertEqual(alerts[0]["evidence"]["distinct_destinations"], 15)

    def test_baseline_detector_handles_ipv6_source_and_destinations(self):
        records = [tcp_syn(ts, dst="2001:db8::20", sport=50000,
                           dport=443, flags="A") for ts in range(21)]
        for bucket in (21, 22, 23):
            records.extend(
                tcp_syn(bucket + i * 0.001, dst=f"2001:db8::{i + 100}",
                        sport=51000 + i, dport=22, flags="S")
                for i in range(15)
            )
        alerts = StatisticalBaselineDetector().detect(records)
        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0]["src_ip"], SRC)
        self.assertEqual(alerts[0]["type"], "baseline_anomaly")

    def test_beaconing_detector_handles_ipv6_addresses(self):
        records = [tcp_syn(i * 30.0, sport=43000 + i, dport=8443)
                   for i in range(8)]
        alerts = BeaconingDetector().detect(records)
        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0]["src_ip"], SRC)
        self.assertEqual(alerts[0]["dst_ip"], DST)

    def test_incident_correlation_links_shared_ipv6_addresses(self):
        alerts = [
            {"type": "port_scan", "src_ip": SRC, "dst_ip": DST,
             "window_start": 1.0, "window_end": 2.0, "severity": "low"},
            {"type": "brute_force", "src_ip": SRC, "dst_ip": DST,
             "window_start": 3.0, "window_end": 4.0, "severity": "low"},
        ]
        incidents = correlate(alerts)
        self.assertEqual(len(incidents), 1)
        self.assertIn(SRC, incidents[0]["entities"])
        self.assertIn(DST, incidents[0]["entities"])


@unittest.skipUnless(HAVE_SCAPY, "Scapy is required to build/read IPv6 pcap packets")
class IPv6PacketParsingTests(unittest.TestCase):

    def test_parser_extracts_ipv6_tcp_udp_and_icmpv6(self):
        packets = [
            IPv6(src=SRC, dst=DST) / TCP(sport=44001, dport=22, flags="S"),
            IPv6(src=SRC, dst=DST) / UDP(sport=44002, dport=9999),
            IPv6(src=SRC, dst=DST) / ICMPv6EchoRequest(),
            IPv6(src=DST, dst=SRC) / ICMPv6EchoReply(),
        ]
        for index, packet in enumerate(packets):
            packet.time = 1000.0 + index
        records = [_parse_scapy_packet(packet) for packet in packets]

        self.assertEqual([r["src_ip"] for r in records], [SRC, SRC, SRC, DST])
        self.assertEqual([r["dst_ip"] for r in records], [DST, DST, DST, SRC])
        self.assertEqual(records[0]["protocol"], "TCP")
        self.assertEqual(records[0]["tcp_flags"], "S")
        self.assertEqual(records[1]["protocol"], "UDP")
        self.assertEqual(records[2]["protocol"], "ICMPv6")
        self.assertEqual(records[2]["icmp_type"], 128)
        self.assertEqual(records[3]["protocol"], "ICMPv6")
        self.assertEqual(records[3]["icmp_type"], 129)

    def test_ipv6_pcap_runs_through_main_analysis(self):
        packets = [
            IPv6(src=SRC, dst=DST) / TCP(sport=45000 + index,
                                         dport=1000 + index, flags="S")
            for index in range(21)
        ]
        for index, packet in enumerate(packets):
            packet.time = 2000.0 + index * 0.02

        with tempfile.TemporaryDirectory() as temp_dir:
            path = os.path.join(temp_dir, "ipv6_scan.pcap")
            wrpcap(path, packets)
            records = capture_pcap_file(path)

        self.assertEqual(len(records), 21)
        self.assertTrue(all(":" in r["src_ip"] and ":" in r["dst_ip"] for r in records))
        result = run_analysis(records)
        scan_alerts = [alert for alert in result["alerts"] if alert.get("type") == "port_scan"]
        self.assertEqual(len(scan_alerts), 1)
        self.assertEqual(scan_alerts[0]["src_ip"], SRC)


if __name__ == "__main__":
    unittest.main()
