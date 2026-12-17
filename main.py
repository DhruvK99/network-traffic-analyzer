"""
main.py
--------
Orchestrates the full pipeline: capture -> classify -> detect -> save results.
This module ties the other components together. Run this to produce
analysis_result.json, which dashboard.py reads.

Usage:
    # Analyze a saved pcap file (captured earlier with Wireshark/tcpdump):
    python main.py --pcap capture.pcap

    # Analyze live traffic (needs root/admin + a real interface):
    python main.py --live --interface eth0 --duration 60

    # Analyze synthetic traffic (no privileges needed -- good for dev/demo):
    python main.py --synthetic --duration 60 --inject-port-scan --inject-syn-flood

    # Add the ICMP and UDP flood scenarios too:
    python main.py --synthetic --duration 60 --inject-port-scan --inject-syn-flood \\
                   --inject-icmp-flood --inject-udp-flood --seed 5

    # Statistical baseline scenario (a normal host suddenly probes 15 hosts/s):
    python main.py --synthetic --duration 60 --inject-baseline-anomaly --seed 5
"""

import argparse
import sys
import time

from capture import capture_live, capture_pcap_file, generate_synthetic_traffic
from classifier import TrafficStats
from detector import AnomalyDetector, evaluate_against_ground_truth
from detectors_extra import (BruteForceDetector, HorizontalScanDetector,
                             IcmpFloodDetector, StatisticalBaselineDetector,
                             UdpFloodDetector, BeaconingDetector,
                             evaluate_baseline_anomaly, evaluate_beaconing,
                             evaluate_brute_force, evaluate_horizontal_scan,
                             evaluate_icmp_flood, evaluate_udp_flood)
from correlator import correlate
from realtime import atomic_write_json


def run_analysis(records,
                  port_scan_threshold=None, port_scan_window=None,
                  syn_flood_threshold=None, syn_flood_window=None,
                  icmp_flood_threshold=None, icmp_flood_window=None,
                  udp_flood_threshold=None, udp_flood_window=None,
                  udp_flood_max_reply_ratio=None,
                  baseline_k=None, baseline_alpha=None,
                  baseline_warmup_seconds=None, baseline_consecutive_buckets=None,
                  baseline_min_increase=None, baseline_allow_list=None,
                  brute_force_threshold=None, brute_force_window=None,
                  horizontal_scan_threshold=None, horizontal_scan_window=None,
                  beaconing_min_connections=None, beaconing_max_cv=None,
                  correlation_gap=60.0):
    print(f"Analyzing {len(records)} packet records...")

    stats = TrafficStats(records)
    summary = stats.summary()

    detector_kwargs = {}
    if port_scan_threshold is not None:
        detector_kwargs["port_scan_threshold"] = port_scan_threshold
    if port_scan_window is not None:
        detector_kwargs["port_scan_window_s"] = port_scan_window
    if syn_flood_threshold is not None:
        detector_kwargs["syn_flood_threshold"] = syn_flood_threshold
    if syn_flood_window is not None:
        detector_kwargs["syn_flood_window_s"] = syn_flood_window

    detector = AnomalyDetector(**detector_kwargs)
    alerts = detector.run_all(records)

    # Extra detectors that follow the common interface in base.py.
    icmp_kwargs = {}
    if icmp_flood_threshold is not None:
        icmp_kwargs["threshold"] = icmp_flood_threshold
    if icmp_flood_window is not None:
        icmp_kwargs["window_s"] = icmp_flood_window
    udp_kwargs = {}
    if udp_flood_threshold is not None:
        udp_kwargs["threshold"] = udp_flood_threshold
    if udp_flood_window is not None:
        udp_kwargs["window_s"] = udp_flood_window
    if udp_flood_max_reply_ratio is not None:
        udp_kwargs["max_reply_ratio"] = udp_flood_max_reply_ratio
    baseline_kwargs = {}
    if baseline_k is not None:
        baseline_kwargs["k"] = baseline_k
    if baseline_alpha is not None:
        baseline_kwargs["alpha"] = baseline_alpha
    if baseline_warmup_seconds is not None:
        baseline_kwargs["warmup_seconds"] = baseline_warmup_seconds
    if baseline_consecutive_buckets is not None:
        baseline_kwargs["consecutive_buckets"] = baseline_consecutive_buckets
    if baseline_min_increase is not None:
        baseline_kwargs["min_increase"] = baseline_min_increase
    if baseline_allow_list is not None:
        baseline_kwargs["allow_list"] = baseline_allow_list
    brute_force_kwargs = {}
    if brute_force_threshold is not None:
        brute_force_kwargs["threshold"] = brute_force_threshold
    if brute_force_window is not None:
        brute_force_kwargs["window_s"] = brute_force_window
    horizontal_scan_kwargs = {}
    if horizontal_scan_threshold is not None:
        horizontal_scan_kwargs["threshold"] = horizontal_scan_threshold
    if horizontal_scan_window is not None:
        horizontal_scan_kwargs["window_s"] = horizontal_scan_window
    beaconing_kwargs = {}
    if beaconing_min_connections is not None:
        beaconing_kwargs["min_connections"] = beaconing_min_connections
    if beaconing_max_cv is not None:
        beaconing_kwargs["max_cv"] = beaconing_max_cv
    # The baseline fixture intentionally probes 15 hosts per second on one
    # port, which is also the raw horizontal-scan signature. Detect it first so
    # the horizontal detector can avoid double-labeling a source already
    # identified by the baseline detector. No detected alert is then removed
    # or altered during correlation.
    baseline_alerts = StatisticalBaselineDetector(**baseline_kwargs).detect(records)
    baseline_sources = {
        alert.get("src_ip") for alert in baseline_alerts if alert.get("src_ip")
    }

    extra_detectors = [IcmpFloodDetector(**icmp_kwargs), UdpFloodDetector(**udp_kwargs)]
    for extra in extra_detectors:
        alerts = alerts + extra.detect(records)
    alerts = alerts + baseline_alerts
    extra_detectors = [
        BruteForceDetector(**brute_force_kwargs),
        HorizontalScanDetector(**horizontal_scan_kwargs,
                               ignored_sources=baseline_sources),
        BeaconingDetector(**beaconing_kwargs),
    ]
    for extra in extra_detectors:
        alerts = alerts + extra.detect(records)
    alerts.sort(key=lambda a: a["window_end"])

    result = {
        "summary": summary,
        "alerts": alerts,
        "incidents": correlate(alerts, gap_s=correlation_gap),
    }

    # If this data has ground-truth tags (synthetic traffic only), include
    # the accuracy evaluation too.
    if records and "_is_attack" in records[0]:
        result["evaluation"] = evaluate_against_ground_truth(records, alerts)
        result["evaluation"]["icmp_flood"] = evaluate_icmp_flood(records, alerts)
        result["evaluation"]["udp_flood"] = evaluate_udp_flood(records, alerts)
        result["evaluation"]["baseline_anomaly"] = evaluate_baseline_anomaly(records, alerts)
        if any(record.get("_attack_type") == "brute_force" for record in records):
            result["evaluation"]["brute_force"] = evaluate_brute_force(records, alerts)
        if any(record.get("_attack_type") == "horizontal_scan" for record in records):
            result["evaluation"]["horizontal_scan"] = evaluate_horizontal_scan(records, alerts)
        if any(record.get("_attack_type") == "beaconing" for record in records):
            result["evaluation"]["beaconing"] = evaluate_beaconing(records, alerts)

    return result


def _analysis_kwargs(args):
    """Collect detector options once for both batch and rolling analysis."""
    allow_list = [ip.strip() for token in args.baseline_allow_list
                  for ip in token.split(",") if ip.strip()]
    return {
        "port_scan_threshold": args.port_scan_threshold,
        "port_scan_window": args.port_scan_window,
        "syn_flood_threshold": args.syn_flood_threshold,
        "syn_flood_window": args.syn_flood_window,
        "icmp_flood_threshold": args.icmp_flood_threshold,
        "icmp_flood_window": args.icmp_flood_window,
        "udp_flood_threshold": args.udp_flood_threshold,
        "udp_flood_window": args.udp_flood_window,
        "udp_flood_max_reply_ratio": args.udp_flood_max_reply_ratio,
        "baseline_k": args.baseline_k,
        "baseline_alpha": args.baseline_alpha,
        "baseline_warmup_seconds": args.baseline_warmup_seconds,
        "baseline_consecutive_buckets": args.baseline_consecutive_buckets,
        "baseline_min_increase": args.baseline_min_increase,
        "baseline_allow_list": allow_list,
        "brute_force_threshold": args.brute_force_threshold,
        "brute_force_window": args.brute_force_window,
        "horizontal_scan_threshold": args.horizontal_scan_threshold,
        "horizontal_scan_window": args.horizontal_scan_window,
        "beaconing_min_connections": args.beaconing_min_connections,
        "beaconing_max_cv": args.beaconing_max_cv,
        "correlation_gap": args.correlation_gap,
    }


def _print_result_summary(result, output_path):
    print(f"\nAnalysis complete. Results written to {output_path}")
    print(f"\nTotal packets: {result['summary']['total_packets']}")
    print(f"Total alerts: {len(result.get('alerts', []))}")
    for alert in result.get("alerts", []):
        print(f"  - {alert}")
    print(f"Total incidents: {len(result.get('incidents', []))}")
    for incident in result.get("incidents", []):
        print(f"  - {incident}")
    if "evaluation" in result:
        print("\nDetection accuracy (vs. injected ground truth):")
        labels = {
            "port_scan": "Port scan", "syn_flood": "SYN flood",
            "icmp_flood": "ICMP flood", "udp_flood": "UDP flood",
            "baseline_anomaly": "Baseline", "brute_force": "Brute force",
            "horizontal_scan": "Horizontal", "beaconing": "Beaconing",
        }
        for key, label in labels.items():
            if key in result["evaluation"]:
                print(f"  {label:<13}: {result['evaluation'][key]}")


def main():
    parser = argparse.ArgumentParser(description="Network Traffic Analyzer")
    source = parser.add_mutually_exclusive_group(required=False)
    source.add_argument("--pcap", metavar="FILE", help="Analyze a saved .pcap file")
    source.add_argument("--live", action="store_true", help="Capture live traffic (needs root)")
    source.add_argument("--synthetic", action="store_true", help="Generate synthetic test traffic")

    parser.add_argument("--live-rolling", action="store_true",
                        help="Continuously analyze a rolling packet buffer")
    parser.add_argument("--replay-pcap", metavar="FILE",
                        help="(--live-rolling only) replay a pcap without root privileges")
    parser.add_argument("--replay-speed", type=float, default=1.0,
                        help="(--replay-pcap only) divide original packet timing by this factor")
    parser.add_argument("--buffer-seconds", type=float, default=120.0,
                        help="(--live-rolling only) rolling buffer size in seconds (default 120)")
    parser.add_argument("--interval-seconds", type=float, default=5.0,
                        help="(--live-rolling only) analysis interval in seconds (default 5)")
    parser.add_argument("--interface", default=None, help="Interface for --live or --live-rolling mode")
    parser.add_argument("--duration", type=int, default=60,
                         help="Duration in seconds (for --live or --synthetic)")
    parser.add_argument("--packet-count", type=int, default=200, help="Max packets for --live mode")

    parser.add_argument("--inject-port-scan", action="store_true",
                         help="(--synthetic only) inject a simulated port scan")
    parser.add_argument("--inject-syn-flood", action="store_true",
                         help="(--synthetic only) inject a simulated SYN flood")
    parser.add_argument("--inject-icmp-flood", action="store_true",
                         help="(--synthetic only) inject a simulated ICMP flood")
    parser.add_argument("--inject-udp-flood", action="store_true",
                         help="(--synthetic only) inject a simulated UDP flood "
                              "(plus a normal fast two-way UDP stream that must not be flagged)")
    parser.add_argument("--inject-baseline-anomaly", action="store_true",
                         help="(--synthetic only) inject sustained unusual host behaviour "
                              "(a normal host probing 15 hosts per second on port 445)")
    parser.add_argument("--inject-brute-force", action="store_true",
                         help="(--synthetic only) inject a login-service SYN burst")
    parser.add_argument("--inject-horizontal-scan", action="store_true",
                         help="(--synthetic only) inject failed SYN probes across many hosts")
    parser.add_argument("--inject-beaconing", action="store_true",
                         help="(--synthetic only) inject periodic TCP check-ins and an irregular negative")
    parser.add_argument("--seed", type=int, default=None, help="(--synthetic only) RNG seed")

    parser.add_argument("--port-scan-threshold", type=int, default=None)
    parser.add_argument("--port-scan-window", type=float, default=None)
    parser.add_argument("--syn-flood-threshold", type=int, default=None)
    parser.add_argument("--syn-flood-window", type=float, default=None)
    parser.add_argument("--icmp-flood-threshold", type=int, default=None)
    parser.add_argument("--icmp-flood-window", type=float, default=None)
    parser.add_argument("--udp-flood-threshold", type=int, default=None)
    parser.add_argument("--udp-flood-window", type=float, default=None)
    parser.add_argument("--udp-flood-max-reply-ratio", type=float, default=None,
                         help="UDP bursts where the victim sends back at least this fraction "
                              "of UDP packets are treated as normal two-way traffic (default 0.2)")

    parser.add_argument("--baseline-k", type=float, default=None,
                         help="Baseline z-score threshold (default 4)")
    parser.add_argument("--baseline-alpha", "--baseline-smoothing-factor",
                         dest="baseline_alpha", type=float, default=None,
                         help="EWMA smoothing factor, in (0, 1] (default 0.1)")
    parser.add_argument("--baseline-warmup-seconds", type=int, default=None,
                         help="Minimum per-host history in seconds (default 10)")
    parser.add_argument("--baseline-consecutive-buckets", type=int, default=None,
                         help="Anomalous 1-second buckets needed for an alert (default 2)")
    parser.add_argument("--baseline-min-increase", type=float, default=None,
                         help="Minimum increase over a host's baseline (default 10)")
    parser.add_argument("--baseline-allow-list", nargs="*", default=[], metavar="IP",
                         help="IPs that must never raise baseline alerts "
                              "(space- or comma-separated)")
    parser.add_argument("--brute-force-threshold", type=int, default=None)
    parser.add_argument("--brute-force-window", type=float, default=None)
    parser.add_argument("--horizontal-scan-threshold", type=int, default=None)
    parser.add_argument("--horizontal-scan-window", type=float, default=None)
    parser.add_argument("--beaconing-min-connections", type=int, default=None,
                        help="Minimum bare SYN starts in a beaconing group (default 8)")
    parser.add_argument("--beaconing-max-cv", type=float, default=None,
                        help="Maximum gap coefficient of variation (default 0.1)")
    parser.add_argument("--correlation-gap", type=float, default=60.0,
                         help="Maximum time-window gap in seconds for incident correlation")

    parser.add_argument("--output", default="analysis_result.json",
                         help="Where to write the JSON analysis result")

    args = parser.parse_args()

    standard_source_count = sum(bool(value) for value in (args.pcap, args.live, args.synthetic))
    selected_source_count = standard_source_count + int(args.live_rolling)
    if selected_source_count != 1:
        parser.error("choose exactly one of --pcap, --live, --synthetic, or --live-rolling")
    if args.replay_pcap and not args.live_rolling:
        parser.error("--replay-pcap requires --live-rolling")
    if args.replay_speed <= 0:
        parser.error("--replay-speed must be > 0")
    if args.buffer_seconds <= 0:
        parser.error("--buffer-seconds must be > 0")
    if args.interval_seconds <= 0:
        parser.error("--interval-seconds must be > 0")
    if args.beaconing_min_connections is not None and args.beaconing_min_connections < 2:
        parser.error("--beaconing-min-connections must be >= 2")
    if args.beaconing_max_cv is not None and args.beaconing_max_cv <= 0:
        parser.error("--beaconing-max-cv must be > 0")
    if args.icmp_flood_threshold is not None and args.icmp_flood_threshold < 1:
        parser.error("--icmp-flood-threshold must be >= 1")
    if args.icmp_flood_window is not None and args.icmp_flood_window <= 0:
        parser.error("--icmp-flood-window must be > 0")
    if args.udp_flood_threshold is not None and args.udp_flood_threshold < 1:
        parser.error("--udp-flood-threshold must be >= 1")
    if args.udp_flood_window is not None and args.udp_flood_window <= 0:
        parser.error("--udp-flood-window must be > 0")
    if (args.udp_flood_max_reply_ratio is not None
            and not 0 <= args.udp_flood_max_reply_ratio <= 1):
        parser.error("--udp-flood-max-reply-ratio must be between 0 and 1")

    analysis_kwargs = _analysis_kwargs(args)

    if args.live_rolling:
        from realtime import RollingAnalyzer, replay_records, start_scapy_capture

        analyzer = RollingAnalyzer(
            run_analysis, output_path=args.output,
            buffer_seconds=args.buffer_seconds,
            interval_seconds=args.interval_seconds,
            analysis_kwargs=analysis_kwargs,
        )
        try:
            analyzer.start_periodic()
        except Exception as exc:
            print(f"Rolling analysis failed: {exc}", file=sys.stderr)
            sys.exit(1)
        if args.replay_pcap:
            print(f"Replaying {args.replay_pcap} at {args.replay_speed:g}x into a "
                  f"{args.buffer_seconds:g}s rolling buffer; Ctrl+C stops replay.")
            try:
                replay_input = capture_pcap_file(args.replay_pcap)
                print(f"Loaded {len(replay_input)} parsed packet records.")
                replay_records(replay_input, analyzer.ingest, speed=args.replay_speed)
            except KeyboardInterrupt:
                print("\nReplay interrupted; writing final rolling analysis...")
            finally:
                if analyzer.error is not None:
                    failure = analyzer.error
                    try:
                        analyzer.stop_periodic(final_analysis=False)
                    except RuntimeError:
                        pass
                    print(f"Rolling analysis failed: {failure}", file=sys.stderr)
                    sys.exit(1)
                try:
                    rolling_result = analyzer.stop_periodic(final_analysis=True)
                except RuntimeError as exc:
                    print(f"Rolling analysis failed: {exc}", file=sys.stderr)
                    sys.exit(1)
            _print_result_summary(rolling_result, args.output)
            return

        print(f"Rolling live capture on {args.interface or 'default interface'}; "
              f"buffer={args.buffer_seconds:g}s, interval={args.interval_seconds:g}s. "
              "Press Ctrl+C to stop (requires root/admin).")
        stop_capture, capture_thread, capture_errors = start_scapy_capture(
            analyzer, interface=args.interface
        )
        try:
            while (capture_thread.is_alive() and not capture_errors
                   and analyzer.error is None):
                time.sleep(0.25)
        except KeyboardInterrupt:
            print("\nStopping live capture and writing final rolling analysis...")
        finally:
            stop_capture.set()
            capture_thread.join(timeout=3.0)
        if analyzer.error is not None:
            failure = analyzer.error
            try:
                analyzer.stop_periodic(final_analysis=False)
            except RuntimeError:
                pass
            print(f"Rolling analysis failed: {failure}", file=sys.stderr)
            sys.exit(1)
        try:
            rolling_result = analyzer.stop_periodic(final_analysis=True)
        except RuntimeError as exc:
            print(f"Rolling analysis failed: {exc}", file=sys.stderr)
            sys.exit(1)
        if capture_errors:
            print(f"Live capture stopped with error: {capture_errors[0]}", file=sys.stderr)
        _print_result_summary(rolling_result, args.output)
        return

    if args.pcap:
        print(f"Reading packets from {args.pcap} ...")
        records = capture_pcap_file(args.pcap)
    elif args.live:
        print(f"Capturing live traffic on {args.interface or 'default interface'} "
              f"for up to {args.duration}s / {args.packet_count} packets "
              f"(requires root/admin)...")
        records = capture_live(interface=args.interface, packet_count=args.packet_count,
                                timeout=args.duration)
    else:
        print(f"Generating {args.duration}s of synthetic traffic "
              f"(port_scan={args.inject_port_scan}, syn_flood={args.inject_syn_flood}, "
              f"icmp_flood={args.inject_icmp_flood}, udp_flood={args.inject_udp_flood}, "
              f"baseline_anomaly={args.inject_baseline_anomaly}, "
              f"brute_force={args.inject_brute_force}, "
              f"horizontal_scan={args.inject_horizontal_scan}, "
              f"beaconing={args.inject_beaconing})...")
        records = generate_synthetic_traffic(
            duration_seconds=args.duration,
            inject_port_scan=args.inject_port_scan,
            inject_syn_flood=args.inject_syn_flood,
            inject_icmp_flood=args.inject_icmp_flood,
            inject_udp_flood=args.inject_udp_flood,
            inject_baseline_anomaly=args.inject_baseline_anomaly,
            inject_brute_force=args.inject_brute_force,
            inject_horizontal_scan=args.inject_horizontal_scan,
            inject_beaconing=args.inject_beaconing,
            seed=args.seed,
        )

    if not records:
        print("No packets captured/generated -- nothing to analyze.")
        sys.exit(1)

    result = run_analysis(records, **analysis_kwargs)

    atomic_write_json(args.output, result)
    print(f"\nAnalysis complete. Results written to {args.output}")

    print(f"\nTotal packets: {result['summary']['total_packets']}")
    print(f"Total alerts: {len(result['alerts'])}")
    for a in result["alerts"]:
        print(f"  - {a}")
    print(f"Total incidents: {len(result['incidents'])}")
    for incident in result["incidents"]:
        print(f"  - {incident}")
    if "evaluation" in result:
        print("\nDetection accuracy (vs. injected ground truth):")
        print("  Port scan  :", result["evaluation"]["port_scan"])
        print("  SYN flood  :", result["evaluation"]["syn_flood"])
        print("  ICMP flood :", result["evaluation"]["icmp_flood"])
        print("  UDP flood  :", result["evaluation"]["udp_flood"])
        print("  Baseline   :", result["evaluation"]["baseline_anomaly"])
        if "brute_force" in result["evaluation"]:
            print("  Brute force:", result["evaluation"]["brute_force"])
        if "horizontal_scan" in result["evaluation"]:
            print("  Horizontal :", result["evaluation"]["horizontal_scan"])
        if "beaconing" in result["evaluation"]:
            print("  Beaconing  :", result["evaluation"]["beaconing"])


if __name__ == "__main__":
    main()
