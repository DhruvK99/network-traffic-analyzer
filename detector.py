"""
detector.py
------------
The "depth" feature of this project: threshold-based anomaly detection over
the captured traffic. Two detectors are implemented:

  1. PORT SCAN detection: flags a source IP that contacts more than
     `port_scan_threshold` distinct destination ports within a sliding
     window of `port_scan_window_s` seconds. This is the classic signature
     of a scan (e.g. `nmap -p1-1000 target`): one source, many ports, in a
     short time.

  2. SYN FLOOD detection: flags a source IP sending more than
     `syn_flood_threshold` bare SYN packets (no matching SYN-ACK/ACK
     completing the handshake) within `syn_flood_window_s` seconds to the
     same destination. This is the classic signature of a SYN flood /
     half-open connection attack.

Both detectors are threshold-based (not ML), deliberately -- this keeps
the logic simple and explainable ("why did you flag this packet?" has a
precise, defensible answer) while still being a genuine detection mechanism,
not just a static rule dump.

`evaluate_against_ground_truth()` below is
what lets you produce real precision/recall numbers when testing against
capture.py's synthetic traffic generator (which tags injected attack
packets with "_is_attack": True).
"""

from collections import defaultdict, deque


DEFAULT_PORT_SCAN_THRESHOLD = 20      # distinct ports from one src in the window
DEFAULT_PORT_SCAN_WINDOW_S = 5.0
DEFAULT_SYN_FLOOD_THRESHOLD = 50      # bare SYNs from one src->dst pair in the window
DEFAULT_SYN_FLOOD_WINDOW_S = 2.0


class AnomalyDetector:
    def __init__(self,
                 port_scan_threshold=DEFAULT_PORT_SCAN_THRESHOLD,
                 port_scan_window_s=DEFAULT_PORT_SCAN_WINDOW_S,
                 syn_flood_threshold=DEFAULT_SYN_FLOOD_THRESHOLD,
                 syn_flood_window_s=DEFAULT_SYN_FLOOD_WINDOW_S):
        self.port_scan_threshold = port_scan_threshold
        self.port_scan_window_s = port_scan_window_s
        self.syn_flood_threshold = syn_flood_threshold
        self.syn_flood_window_s = syn_flood_window_s

    def detect_port_scans(self, records):
        """Sliding-window scan: for each source IP, track (timestamp, dst_port)
        pairs. Whenever the count of DISTINCT ports within the trailing window
        exceeds the threshold, emit one alert (and don't re-alert on every
        single packet after that -- one alert per burst)."""
        alerts = []
        # Only count PROBE-like packets. Counting every packet's destination
        # port causes false positives: a busy server replying to a browser
        # with 30 parallel connections sends packets to 30 different
        # (ephemeral) destination ports, which looks like a scan but isn't.
        # Real scan probes are TCP packets with a bare SYN (SYN/connect scan)
        # or unusual flag combos used by stealth scans (FIN '', 'F', 'FPU'
        # = NULL, FIN, Xmas). Replies (SA, A, PA, RA...) are ignored.
        # Limitation: UDP scans are not detected by this rule.
        SCAN_PROBE_FLAGS = {"S", "F", "FPU", ""}
        tcp_udp_records = [
            r for r in records
            if r["dst_port"] is not None
            and r["protocol"] in ("TCP", "HTTP", "DNS")
            and r.get("tcp_flags") in SCAN_PROBE_FLAGS
        ]
        tcp_udp_records.sort(key=lambda r: r["timestamp"])

        window = defaultdict(deque)     # src_ip -> deque of (timestamp, port)
        already_alerted = defaultdict(lambda: False)

        for r in tcp_udp_records:
            src = r["src_ip"]
            t = r["timestamp"]
            port = r["dst_port"]

            dq = window[src]
            dq.append((t, port))
            # Drop entries outside the trailing window
            while dq and (t - dq[0][0]) > self.port_scan_window_s:
                dq.popleft()

            distinct_ports = {p for (_, p) in dq}
            if len(distinct_ports) > self.port_scan_threshold:
                if not already_alerted[src]:
                    alerts.append({
                        "type": "port_scan",
                        "src_ip": src,
                        "distinct_ports": len(distinct_ports),
                        "window_end": t,
                        "window_start": t - self.port_scan_window_s,
                    })
                    already_alerted[src] = True
            else:
                # Allow re-alerting if the source goes quiet and scans again later
                already_alerted[src] = False

        return alerts

    def detect_syn_floods(self, records):
        """Sliding-window: for each DESTINATION (ip, port), track bare-SYN
        packets (flags == 'S', not 'SA') regardless of which source sent them.

        Important design choice: real SYN flood attacks very often spoof the
        source IP address (e.g. `hping3 --rand-source`), so a detector that
        counts SYNs per (src, dst) pair will miss the attack entirely -- each
        forged source only ever sends one or two SYNs. What actually matters
        to the victim is the total number of half-open connections building
        up on one of its ports, regardless of who claims to be sending them.
        This mirrors how real SYN-cookie defenses trigger: on a per-listening-
        socket half-open count, not a per-source count."""
        alerts = []
        syn_records = [
            r for r in records
            if r.get("tcp_flags") == "S" and r["protocol"] in ("TCP", "HTTP", "DNS")
        ]
        syn_records.sort(key=lambda r: r["timestamp"])

        window = defaultdict(deque)   # (dst_ip, dst_port) -> deque of (timestamp, src_ip)
        already_alerted = defaultdict(lambda: False)

        for r in syn_records:
            key = (r["dst_ip"], r["dst_port"])
            t = r["timestamp"]

            dq = window[key]
            dq.append((t, r["src_ip"]))
            while dq and (t - dq[0][0]) > self.syn_flood_window_s:
                dq.popleft()

            if len(dq) > self.syn_flood_threshold:
                if not already_alerted[key]:
                    distinct_sources = len({s for (_, s) in dq})
                    alerts.append({
                        "type": "syn_flood",
                        "dst_ip": key[0],
                        "dst_port": key[1],
                        "syn_count": len(dq),
                        "distinct_source_ips": distinct_sources,
                        "likely_spoofed": distinct_sources > len(dq) * 0.5,
                        "window_end": t,
                        "window_start": t - self.syn_flood_window_s,
                    })
                    already_alerted[key] = True
            else:
                already_alerted[key] = False

        return alerts

    def run_all(self, records):
        alerts = []
        alerts.extend(self.detect_port_scans(records))
        alerts.extend(self.detect_syn_floods(records))
        alerts.sort(key=lambda a: a["window_end"])
        return alerts


def evaluate_against_ground_truth(records, alerts):
    """
    Only usable with capture.py's generate_synthetic_traffic() output, which
    tags injected attack packets with "_attack_type": "port_scan"|"syn_flood".
    Produces separate precision/recall for each detector, since they key on
    different things:
      - Port scan ground truth is SOURCE-based (which IP did the scanning).
      - SYN flood ground truth is DESTINATION-based (which IP/port was
        flooded), because real floods typically spoof the source, so
        matching on source doesn't make sense there.

    This gives a real number instead of "it seemed to work" -- e.g. "port scan detector: 1/1 recall, 0 false
    positives; SYN flood detector: 1/1 recall, 0 false positives."
    """
    result = {}

    # ---- Port scan evaluation (source-based) ----
    actual_scan_sources = {
        r["src_ip"] for r in records if r.get("_attack_type") == "port_scan"
    }
    normal_sources = {r["src_ip"] for r in records if not r.get("_is_attack")}
    scan_alerts = [a for a in alerts if a["type"] == "port_scan"]
    flagged_scan_sources = {a["src_ip"] for a in scan_alerts}

    ps_tp = flagged_scan_sources & actual_scan_sources
    ps_fp = flagged_scan_sources & normal_sources
    ps_fn = actual_scan_sources - flagged_scan_sources

    result["port_scan"] = {
        "actual_attacker_ips": sorted(actual_scan_sources),
        "flagged_ips": sorted(flagged_scan_sources),
        "true_positives": sorted(ps_tp),
        "false_positives": sorted(ps_fp),
        "false_negatives": sorted(ps_fn),
        "precision": round(len(ps_tp) / len(flagged_scan_sources), 3) if flagged_scan_sources else None,
        "recall": round(len(ps_tp) / len(actual_scan_sources), 3) if actual_scan_sources else None,
    }

    # ---- SYN flood evaluation (destination-based) ----
    actual_flood_targets = {
        (r["dst_ip"], r["dst_port"])
        for r in records if r.get("_attack_type") == "syn_flood"
    }
    normal_dests = {
        (r["dst_ip"], r["dst_port"])
        for r in records if not r.get("_is_attack") and r["dst_port"] is not None
    }
    flood_alerts = [a for a in alerts if a["type"] == "syn_flood"]
    flagged_flood_targets = {(a["dst_ip"], a["dst_port"]) for a in flood_alerts}

    sf_tp = flagged_flood_targets & actual_flood_targets
    sf_fp = flagged_flood_targets & normal_dests
    sf_fn = actual_flood_targets - flagged_flood_targets

    result["syn_flood"] = {
        "actual_flood_targets": sorted(actual_flood_targets),
        "flagged_targets": sorted(flagged_flood_targets),
        "true_positives": sorted(sf_tp),
        "false_positives": sorted(sf_fp),
        "false_negatives": sorted(sf_fn),
        "precision": round(len(sf_tp) / len(flagged_flood_targets), 3) if flagged_flood_targets else None,
        "recall": round(len(sf_tp) / len(actual_flood_targets), 3) if actual_flood_targets else None,
    }

    return result
