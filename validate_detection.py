"""
validate_detection.py
-----------------------
Runs the anomaly detector against several synthetic scenarios and (if you
have real captures) against real nmap/hping3 traffic, producing a summary
table of precision/recall. Also includes a threshold
sensitivity sweep so you can show *why* you picked the thresholds you did
-- this is exactly the "trade-off discussion" that separates a 30-mark
project from a checklist of features.

Usage:
    python validate_detection.py                  # synthetic scenarios only
    python validate_detection.py --pcap scan.pcap  # also validate against a
                                                    # real nmap capture (no
                                                    # ground truth available,
                                                    # just shows what fired)

Output:
    validation_results.csv   -- one row per scenario/threshold combination
"""

import argparse
import csv

from capture import generate_synthetic_traffic, capture_pcap_file
from detector import AnomalyDetector, evaluate_against_ground_truth


SCENARIOS = [
    {"name": "clean_traffic_only", "port_scan": False, "syn_flood": False},
    {"name": "port_scan_only", "port_scan": True, "syn_flood": False},
    {"name": "syn_flood_only", "port_scan": False, "syn_flood": True},
    {"name": "both_attacks", "port_scan": True, "syn_flood": True},
]

# Sweep several port-scan thresholds to demonstrate the sensitivity
# trade-off (lower threshold = catches attacks faster but risks more false
# positives on legitimate bursty clients, e.g. a browser opening many tabs;
# too high a threshold and a real scan slips through undetected -- 150 is
# deliberately set above our injected scan's ~119 ports so you can see and
# report a genuine miss, not just a wall of 100% recall).
PORT_SCAN_THRESHOLDS_TO_SWEEP = [10, 20, 40, 150]


def run_synthetic_scenarios():
    rows = []
    for scenario in SCENARIOS:
        for threshold in PORT_SCAN_THRESHOLDS_TO_SWEEP:
            records = generate_synthetic_traffic(
                duration_seconds=90, normal_pps=6,
                inject_port_scan=scenario["port_scan"],
                inject_syn_flood=scenario["syn_flood"],
                seed=42,  # fixed seed -> reproducible, comparable across thresholds
            )
            detector = AnomalyDetector(port_scan_threshold=threshold)
            alerts = detector.run_all(records)
            evaluation = evaluate_against_ground_truth(records, alerts)

            row = {
                "scenario": scenario["name"],
                "port_scan_threshold": threshold,
                "total_packets": len(records),
                "alerts_raised": len(alerts),
                "port_scan_precision": evaluation["port_scan"]["precision"],
                "port_scan_recall": evaluation["port_scan"]["recall"],
                "port_scan_false_positives": len(evaluation["port_scan"]["false_positives"]),
                "syn_flood_precision": evaluation["syn_flood"]["precision"],
                "syn_flood_recall": evaluation["syn_flood"]["recall"],
                "syn_flood_false_positives": len(evaluation["syn_flood"]["false_positives"]),
            }
            rows.append(row)
            print(f"[{scenario['name']:20s}] threshold={threshold:3d}  "
                  f"alerts={len(alerts)}  "
                  f"port_scan(P={row['port_scan_precision']},R={row['port_scan_recall']})  "
                  f"syn_flood(P={row['syn_flood_precision']},R={row['syn_flood_recall']})")
    return rows


def run_pcap_validation(pcap_path):
    """No ground truth available for a real capture, so this just reports
    what the detector flagged -- useful to sanity-check against a real
    nmap/hping3 capture you made yourself and can manually confirm."""
    print(f"\n--- Validating against real capture: {pcap_path} ---")
    records = capture_pcap_file(pcap_path)
    print(f"Loaded {len(records)} packets from pcap")
    detector = AnomalyDetector()
    alerts = detector.run_all(records)
    print(f"Alerts raised: {len(alerts)}")
    for a in alerts:
        print(f"  {a}")
    return alerts


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--pcap", default=None,
                         help="Optional: also validate against a real .pcap capture")
    args = parser.parse_args()

    print("=== Running synthetic scenario + threshold sweep ===\n")
    rows = run_synthetic_scenarios()

    with open("validation_results.csv", "w", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=list(rows[0].keys()))
        writer.writeheader()
        writer.writerows(rows)
    print("\nResults written to validation_results.csv")

    if args.pcap:
        run_pcap_validation(args.pcap)


if __name__ == "__main__":
    main()
