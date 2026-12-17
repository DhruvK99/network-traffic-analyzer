"""
detectors_extra.py
-------------------
New detectors that follow the common interface in base.py. Each one is a
class with a detect(records) method that returns a list of alerts built with
make_alert(). The original detectors in detector.py are not touched.

Detectors in this file:
  1. IcmpFloodDetector  -- too many ICMP echo requests (pings) reaching one
                           destination within a short sliding window.
  2. UdpFloodDetector   -- too many UDP packets reaching one destination within
                           a short sliding window, with almost no UDP coming
                           back (a one-way flow).
  3. StatisticalBaselineDetector -- sustained changes in a source host's
                           per-second SYN / unique-port / unique-destination
                           behaviour compared with that host's own history.
"""

import ipaddress
import math
from bisect import bisect_left, bisect_right
from collections import Counter, defaultdict, deque

from base import BaseDetector, make_alert


DEFAULT_ICMP_FLOOD_THRESHOLD = 100   # echo requests to one destination in the window
DEFAULT_ICMP_FLOOD_WINDOW_S = 2.0

DEFAULT_UDP_FLOOD_THRESHOLD = 100    # UDP packets to one destination in the window
DEFAULT_UDP_FLOOD_WINDOW_S = 2.0
DEFAULT_UDP_FLOOD_MAX_REPLY_RATIO = 0.2   # replies / packets; at or above this = normal

ICMP_ECHO_REQUEST = 8       # ICMPv4 Echo Request
ICMPV6_ECHO_REQUEST = 128   # ICMPv6 Echo Request


class IcmpFloodDetector(BaseDetector):
    """Flags a destination that receives more than `threshold` ICMP echo
    requests within `window_s` seconds (more than 50 pings per second with
    the defaults; an ordinary ping sends about one per second).

    Only echo REQUESTS are counted. A flooded host answers every request with
    an echo reply, so counting all ICMP packets would also flag the attacker
    as the "victim" of a second flood. This is the same lesson as the port
    scan detector: count the probes, not the replies.

    If a record has no ICMP type (an old capture parsed without it), every
    ICMP packet is counted instead.

    One alert is raised per burst, like the existing detectors. When the burst
    ends, the alert is completed with the peak rate, the total number of
    requests, the number of distinct sources and a severity level.
    """

    name = "icmp_flood"

    def __init__(self, threshold=DEFAULT_ICMP_FLOOD_THRESHOLD,
                 window_s=DEFAULT_ICMP_FLOOD_WINDOW_S):
        if threshold < 1:
            raise ValueError("threshold must be >= 1")
        if window_s <= 0:
            raise ValueError("window_s must be > 0")
        self.threshold = int(threshold)
        self.window_s = float(window_s)

    def detect(self, records):
        per_dst = defaultdict(list)          # destination -> [(timestamp, source)]
        for r in records:
            protocol = r.get("protocol")
            if protocol not in ("ICMP", "ICMPv6"):
                continue
            icmp_type = r.get("icmp_type")
            expected_request_type = (ICMPV6_ECHO_REQUEST if protocol == "ICMPv6"
                                     else ICMP_ECHO_REQUEST)
            if icmp_type is not None and icmp_type != expected_request_type:
                continue                     # replies, unreachable, etc.
            per_dst[r["dst_ip"]].append((r["timestamp"], r["src_ip"]))

        alerts = []
        for dst, packets in per_dst.items():
            packets.sort()
            window = deque()                 # (timestamp, source) inside the window
            src_in_window = defaultdict(int)
            current = None                   # state of the burst being tracked

            for ts, src in packets:
                window.append((ts, src))
                src_in_window[src] += 1
                while window and ts - window[0][0] > self.window_s:
                    _, old_src = window.popleft()
                    src_in_window[old_src] -= 1
                    if src_in_window[old_src] == 0:
                        del src_in_window[old_src]

                if len(window) > self.threshold:
                    if current is None:      # a new burst starts here
                        current = {
                            "start": ts - self.window_s, "end": ts,
                            "peak": 0, "total": 0, "sources": set(),
                            "peak_sources": 0,
                        }
                        alerts_index = len(alerts)
                        alerts.append(None)  # placeholder, filled in below
                    current["peak"] = max(current["peak"], len(window))
                    current["peak_sources"] = max(current["peak_sources"],
                                                  len(src_in_window))
                    current["sources"].add(src)
                    current["total"] += 1
                elif current is not None:    # burst is over
                    alerts[alerts_index] = self._finish(dst, current)
                    current = None

            if current is not None:          # burst runs to the end of the capture
                alerts[alerts_index] = self._finish(dst, current)

        alerts = [a for a in alerts if a is not None]
        alerts.sort(key=lambda a: a["window_end"])
        return alerts

    def _finish(self, dst, burst):
        ratio = burst["peak"] / self.threshold
        severity = "high" if ratio >= 5 else "medium" if ratio >= 2 else "low"
        single_source = next(iter(burst["sources"])) if len(burst["sources"]) == 1 else None
        return make_alert(
            "icmp_flood", burst["start"], burst["end"], severity,
            src_ip=single_source, dst_ip=dst,
            evidence={
                "peak_requests_in_window": burst["peak"],
                "peak_rate_pps": round(burst["peak"] / self.window_s, 1),
                "requests_after_threshold": burst["total"],
                "distinct_sources": burst["peak_sources"],
                "likely_spoofed": burst["peak_sources"] >= 10,
            },
        )


class UdpFloodDetector(BaseDetector):
    """Flags a destination that receives more than `threshold` UDP packets
    within `window_s` seconds (more than 50 packets per second with the
    defaults) while hardly any UDP comes back.

    Why the reply check exists: a UDP flood is a ONE-WAY stream. But ordinary
    traffic can also be fast: a QUIC or video download delivers hundreds of
    UDP packets per second to your laptop, and DNS or game servers answer
    quickly too. Those flows are two-way, because the receiver sends
    acknowledgements or answers back from the same port. So after a burst is
    found by counting packets, the detector measures how many UDP packets the
    victim sent back FROM the port(s) being hit during the burst. If that is
    `max_reply_ratio` (20%) or more of the burst, the traffic is a normal
    conversation and no alert is raised. A flooded closed port answers with
    ICMP "port unreachable", which is not UDP, so it still counts as one-way.

    Other details:
      * Counting is per destination IP (all ports together), so a flood that
        sprays random ports is still caught.
      * Multicast and broadcast destinations are ignored (mDNS, SSDP).
      * UDP is recognised as a record with protocol UDP or DNS and no TCP
        flags (capture.py labels port-53 traffic "DNS" for both TCP and UDP;
        TCP records always carry flags, UDP records never do).
      * One alert per burst, like the other detectors.

    Known limitation: a flood against a service that answers every packet
    (an open DNS or NTP server) looks like a normal conversation and is not
    flagged by this rule.
    """

    name = "udp_flood"

    def __init__(self, threshold=DEFAULT_UDP_FLOOD_THRESHOLD,
                 window_s=DEFAULT_UDP_FLOOD_WINDOW_S,
                 max_reply_ratio=DEFAULT_UDP_FLOOD_MAX_REPLY_RATIO):
        if threshold < 1:
            raise ValueError("threshold must be >= 1")
        if window_s <= 0:
            raise ValueError("window_s must be > 0")
        if not 0 <= max_reply_ratio <= 1:
            raise ValueError("max_reply_ratio must be between 0 and 1")
        self.threshold = int(threshold)
        self.window_s = float(window_s)
        self.max_reply_ratio = float(max_reply_ratio)

    @staticmethod
    def _is_udp(r):
        return (r.get("protocol") in ("UDP", "DNS")
                and r.get("tcp_flags") is None
                and r.get("dst_port") is not None)

    @staticmethod
    def _is_multicast_or_broadcast(ip):
        try:
            address = ipaddress.ip_address(str(ip))
        except ValueError:
            return False
        if address.is_multicast:
            return True
        if isinstance(address, ipaddress.IPv4Address):
            return (address == ipaddress.IPv4Address("255.255.255.255")
                    or str(address).endswith(".255"))
        return False

    def detect(self, records):
        forward = defaultdict(list)   # dst_ip -> [(ts, src_ip, dst_port, length)]
        sent = defaultdict(list)      # (src_ip, src_port) -> [ts] of everything sent
        for r in records:
            if not self._is_udp(r):
                continue
            ts = r["timestamp"]
            sent[(r["src_ip"], r.get("src_port"))].append(ts)
            if not self._is_multicast_or_broadcast(r["dst_ip"]):
                forward[r["dst_ip"]].append(
                    (ts, r["src_ip"], r["dst_port"], r.get("length") or 0))
        for times in sent.values():
            times.sort()

        alerts = []
        for dst, packets in forward.items():
            packets.sort()
            for burst in self._find_bursts(packets):
                alert = self._finish(dst, burst, packets, sent)
                if alert is not None:
                    alerts.append(alert)
        alerts.sort(key=lambda a: a["window_end"])
        return alerts

    def _find_bursts(self, packets):
        """Sliding window over one destination's packets. Returns a list of
        dicts with the start, end and peak of every period during which the
        window held more than `threshold` packets."""
        bursts = []
        window = deque()
        current = None
        for pkt in packets:
            ts = pkt[0]
            window.append(pkt)
            while ts - window[0][0] > self.window_s:
                window.popleft()
            if len(window) > self.threshold:
                if current is None:
                    current = {"start": window[0][0], "end": ts, "peak": 0}
                current["end"] = ts
                current["peak"] = max(current["peak"], len(window))
            elif current is not None:
                bursts.append(current)
                current = None
        if current is not None:
            bursts.append(current)
        return bursts

    def _finish(self, dst, burst, packets, sent):
        times = [p[0] for p in packets]
        lo = bisect_left(times, burst["start"])
        hi = bisect_right(times, burst["end"])
        in_burst = packets[lo:hi]
        count = len(in_burst)

        # How many UDP packets did the victim send back from the ports that
        # were being hit, while the burst lasted?
        ports = Counter(p[2] for p in in_burst)
        replies = 0
        for port in ports:
            back = sent.get((dst, port))
            if back:
                replies += (bisect_right(back, burst["end"])
                            - bisect_left(back, burst["start"]))
        reply_ratio = replies / count
        if reply_ratio >= self.max_reply_ratio:
            return None                      # two-way conversation, not a flood

        sources = {p[1] for p in in_burst}
        ratio = burst["peak"] / self.threshold
        severity = "high" if ratio >= 5 else "medium" if ratio >= 2 else "low"
        return make_alert(
            "udp_flood", burst["start"], burst["end"], severity,
            src_ip=next(iter(sources)) if len(sources) == 1 else None,
            dst_ip=dst,
            evidence={
                "peak_packets_in_window": burst["peak"],
                "peak_rate_pps": round(burst["peak"] / self.window_s, 1),
                "packets_in_burst": count,
                "bytes_in_burst": sum(p[3] for p in in_burst),
                "burst_duration_s": round(burst["end"] - burst["start"], 2),
                "top_dst_port": ports.most_common(1)[0][0],
                "distinct_dst_ports": len(ports),
                "distinct_sources": len(sources),
                "likely_spoofed": len(sources) >= 10,
                "reply_ratio": round(reply_ratio, 3),
            },
        )


def evaluate_udp_flood(records, alerts):
    """Precision and recall for the UDP flood detector against the ground
    truth that capture.py's synthetic generator attaches (records tagged with
    "_attack_type": "udp_flood"). Matching is done on the DESTINATION, like
    the other flood evaluations, because floods can use spoofed sources."""
    actual = {r["dst_ip"] for r in records if r.get("_attack_type") == "udp_flood"}
    flagged = {a["dst_ip"] for a in alerts if a["type"] == "udp_flood"}

    tp = flagged & actual
    fp = flagged - actual
    fn = actual - flagged
    return {
        "actual_flood_targets": sorted(actual),
        "flagged_targets": sorted(flagged),
        "true_positives": sorted(tp),
        "false_positives": sorted(fp),
        "false_negatives": sorted(fn),
        "precision": round(len(tp) / len(flagged), 3) if flagged else None,
        "recall": round(len(tp) / len(actual), 3) if actual else None,
    }


def evaluate_icmp_flood(records, alerts):
    """Precision and recall for the ICMP flood detector against the ground
    truth that capture.py's synthetic generator attaches (records tagged with
    "_attack_type": "icmp_flood"). Like the SYN flood evaluation, matching is
    done on the DESTINATION (the flooded host), because floods can use
    spoofed sources."""
    actual = {r["dst_ip"] for r in records if r.get("_attack_type") == "icmp_flood"}
    flagged = {a["dst_ip"] for a in alerts if a["type"] == "icmp_flood"}

    tp = flagged & actual
    fp = flagged - actual
    fn = actual - flagged
    return {
        "actual_flood_targets": sorted(actual),
        "flagged_targets": sorted(flagged),
        "true_positives": sorted(tp),
        "false_positives": sorted(fp),
        "false_negatives": sorted(fn),
        "precision": round(len(tp) / len(flagged), 3) if flagged else None,
        "recall": round(len(tp) / len(actual), 3) if actual else None,
    }


# ---------------------------------------------------------------------------
# Per-host statistical baseline detector
# ---------------------------------------------------------------------------
DEFAULT_BASELINE_K = 4.0
DEFAULT_BASELINE_ALPHA = 0.1
DEFAULT_BASELINE_WARMUP_SECONDS = 10
DEFAULT_BASELINE_CONSECUTIVE_BUCKETS = 2
DEFAULT_BASELINE_MIN_INCREASE = 10

_BASELINE_MEASURES = ("syn_attempts", "distinct_dst_ports", "distinct_dst_ips")


class _EwmaStats:
    """Exponentially weighted mean and variance for one count-valued measure."""

    def __init__(self, alpha):
        self.alpha = alpha
        self.mean = None
        self.variance = 0.0

    def update(self, value):
        if self.mean is None:
            self.mean = float(value)
            self.variance = 0.0
            return

        delta = float(value) - self.mean
        # Update the variance using the deviation from the previous mean.
        self.variance = (1.0 - self.alpha) * (
            self.variance + self.alpha * delta * delta
        )
        self.mean += self.alpha * delta

    def deviation(self, value):
        """Return a finite, count-friendly z-score against the frozen baseline.

        Counts are discrete and can have an exactly-zero EW variance during a
        perfectly steady warm-up. In that degenerate case only, use a one-count
        standard-deviation floor to keep the score finite. Otherwise use the
        learned standard deviation; the absolute-change guard prevents small
        changes from being flagged just because variance is tiny.
        """
        if self.mean is None:
            return 0.0
        sigma = math.sqrt(max(self.variance, 0.0))
        if sigma < 1e-9:
            sigma = 1.0
        return (float(value) - self.mean) / sigma


class StatisticalBaselineDetector(BaseDetector):
    """Find sustained changes in each source IP's per-second behaviour.

    No packet/byte rate is used. The three measurements are bare outgoing TCP
    SYNs, unique destination ports, and unique destination IPs in each
    one-second bucket. A suspicious bucket is compared with the host's *prior*
    EWMA baseline; anomalous buckets are excluded from baseline updates so a
    sustained episode cannot train itself into looking normal.
    """

    name = "baseline_anomaly"

    def __init__(self, k=DEFAULT_BASELINE_K, alpha=DEFAULT_BASELINE_ALPHA,
                 warmup_seconds=DEFAULT_BASELINE_WARMUP_SECONDS,
                 consecutive_buckets=DEFAULT_BASELINE_CONSECUTIVE_BUCKETS,
                 min_increase=DEFAULT_BASELINE_MIN_INCREASE,
                 allow_list=None):
        if k <= 0:
            raise ValueError("k must be > 0")
        if not 0 < alpha <= 1:
            raise ValueError("alpha must be in (0, 1]")
        if warmup_seconds < 1:
            raise ValueError("warmup_seconds must be >= 1")
        if consecutive_buckets < 1:
            raise ValueError("consecutive_buckets must be >= 1")
        if min_increase < 0:
            raise ValueError("min_increase must be >= 0")

        self.k = float(k)
        self.alpha = float(alpha)
        self.warmup_seconds = int(warmup_seconds)
        self.consecutive_buckets = int(consecutive_buckets)
        self.min_increase = float(min_increase)
        self.allow_list = {str(ip).strip() for ip in (allow_list or []) if str(ip).strip()}

    def detect(self, records):
        # src -> integer second -> records. Sorting is unnecessary for correct
        # bucketing, but deterministic iteration makes alerts reproducible.
        per_host = defaultdict(lambda: defaultdict(list))
        for record in records:
            src = record.get("src_ip")
            ts = record.get("timestamp")
            if not src or ts is None or src in self.allow_list:
                continue
            per_host[src][math.floor(float(ts))].append(record)

        alerts = []
        for src, host_buckets in per_host.items():
            first_bucket = min(host_buckets)
            last_bucket = max(host_buckets)
            stats = {name: _EwmaStats(self.alpha) for name in _BASELINE_MEASURES}
            non_empty_buckets = 0
            consecutive = 0
            episode_start = None
            episode_alerted = False

            for bucket in range(first_bucket, last_bucket + 1):
                bucket_records = host_buckets.get(bucket, ())
                observed = self._measure_bucket(bucket_records)

                # Require the full interval and enough active buckets *before*
                # considering the current bucket for an alert.
                warmed_up = (
                    bucket - first_bucket >= self.warmup_seconds
                    and non_empty_buckets >= 5
                )

                anomalous = {}
                raw_deviations = {}
                if warmed_up:
                    for name in _BASELINE_MEASURES:
                        model = stats[name]
                        if model.mean is None:
                            continue
                        delta = observed[name] - model.mean
                        z_score = model.deviation(observed[name])
                        if delta >= self.min_increase and z_score > self.k:
                            raw_deviations[name] = z_score
                            anomalous[name] = {
                                "observed": int(observed[name]),
                                "expected": round(model.mean, 3),
                                "deviation_stddev": round(z_score, 3),
                            }

                if anomalous:
                    if consecutive == 0:
                        episode_start = float(bucket)
                        episode_alerted = False
                    consecutive += 1

                    if consecutive >= self.consecutive_buckets and not episode_alerted:
                        measure_count = len(anomalous)
                        max_deviation = max(raw_deviations.values())
                        if measure_count == 3 or max_deviation > 10:
                            severity = "high"
                        elif measure_count == 2:
                            severity = "medium"
                        else:
                            severity = "low"

                        alerts.append(make_alert(
                            "baseline_anomaly", episode_start, float(bucket), severity,
                            src_ip=src,
                            evidence={
                                "anomalous_measures": list(anomalous.keys()),
                                "measure_details": anomalous,
                                "consecutive_buckets": consecutive,
                            },
                        ))
                        episode_alerted = True
                    # Do not update any measure while a suspicious episode is
                    # active, including its first bucket before confirmation.
                else:
                    consecutive = 0
                    episode_start = None
                    episode_alerted = False
                    for name in _BASELINE_MEASURES:
                        stats[name].update(observed[name])

                if bucket_records:
                    non_empty_buckets += 1

        alerts.sort(key=lambda alert: alert["window_end"])
        return alerts

    @staticmethod
    def _is_initiating(record):
        """False for packets that are replies or part of an established
        conversation: TCP packets carrying ACK (SYN-ACK, ACK, PSH-ACK, FIN-ACK)
        and ICMP packets that are not echo requests. Bare SYN, FIN-only, NULL
        and Xmas probes, UDP and echo requests all count as initiating.
        Known limitation: UDP replies (for example a DNS server answering many
        clients) cannot be told apart from UDP requests and are still counted."""
        flags = record.get("tcp_flags")
        if flags is not None:
            return "A" not in str(flags)
        protocol = record.get("protocol")
        if protocol in ("ICMP", "ICMPv6"):
            icmp_type = record.get("icmp_type")
            expected_request_type = 128 if protocol == "ICMPv6" else 8
            return icmp_type is None or icmp_type == expected_request_type
        return True

    @staticmethod
    def _measure_bucket(records):
        syn_attempts = 0
        dst_ports = set()
        dst_ips = set()
        for record in records:
            # The record parser classifies some TCP packets as DNS based on
            # port 53, so include that label as well as TCP/HTTP. UDP records
            # have no TCP flags and therefore cannot match this condition.
            if (record.get("protocol") in ("TCP", "HTTP", "DNS")
                    and record.get("tcp_flags") == "S"):
                syn_attempts += 1

            # Destination diversity only counts packets a host INITIATES. A busy
            # web server answering 30 browsers sends packets to 30 different
            # (ephemeral) client ports, which would otherwise look like a sweep.
            # Same lesson as the port scan and ICMP detectors: count the probes,
            # not the replies.
            if not StatisticalBaselineDetector._is_initiating(record):
                continue
            dst_ip = record.get("dst_ip")
            if dst_ip:
                dst_ips.add(dst_ip)
            dst_port = record.get("dst_port")
            if dst_port is not None:
                dst_ports.add(dst_port)

        return {
            "syn_attempts": syn_attempts,
            "distinct_dst_ports": len(dst_ports),
            "distinct_dst_ips": len(dst_ips),
        }

# Keep the more general statistical name and the alert-type-oriented name so
# callers can use either natural import without creating a second detector.
BaselineAnomalyDetector = StatisticalBaselineDetector


def evaluate_baseline_anomaly(records, alerts):
    """Evaluate source-host baseline alerts against synthetic ground truth."""
    actual_sources = {
        record["src_ip"] for record in records
        if record.get("_attack_type") == "baseline_anomaly"
    }
    flagged_sources = {
        alert.get("src_ip") for alert in alerts
        if alert.get("type") == "baseline_anomaly" and alert.get("src_ip")
    }

    true_positives = flagged_sources & actual_sources
    false_positives = flagged_sources - actual_sources
    false_negatives = actual_sources - flagged_sources
    return {
        "actual_sources": sorted(actual_sources),
        "flagged_sources": sorted(flagged_sources),
        "true_positives": sorted(true_positives),
        "false_positives": sorted(false_positives),
        "false_negatives": sorted(false_negatives),
        "precision": round(len(true_positives) / len(flagged_sources), 3)
                     if flagged_sources else None,
        "recall": round(len(true_positives) / len(actual_sources), 3)
                 if actual_sources else None,
    }


# ---------------------------------------------------------------------------
# Brute-force and horizontal-scan detectors
# ---------------------------------------------------------------------------
DEFAULT_BRUTE_FORCE_THRESHOLD = 10
DEFAULT_BRUTE_FORCE_WINDOW_S = 30.0
DEFAULT_LOGIN_SERVICES = {
    21: "FTP",
    22: "SSH",
    23: "Telnet",
    25: "SMTP",
    110: "POP3",
    143: "IMAP",
    445: "SMB",
    1433: "MSSQL",
    3306: "MySQL",
    3389: "RDP",
    5432: "PostgreSQL",
    5900: "VNC",
}

DEFAULT_HORIZONTAL_SCAN_THRESHOLD = 15
DEFAULT_HORIZONTAL_SCAN_WINDOW_S = 10.0
DEFAULT_HORIZONTAL_SCAN_RESPONSE_TIMEOUT_S = 2.0
DEFAULT_HORIZONTAL_SCAN_IGNORED_PORTS = {80, 443}


class BruteForceDetector(BaseDetector):
    """Detect repeated TCP connection attempts against a login service.

    Attempts are grouped by source, destination host, and destination port.
    Only bare SYNs count, and a source port is counted once within a sliding
    window so TCP SYN retransmissions do not inflate the attempt count.
    """

    name = "brute_force"

    def __init__(self, threshold=DEFAULT_BRUTE_FORCE_THRESHOLD,
                 window_s=DEFAULT_BRUTE_FORCE_WINDOW_S, services=None):
        if threshold < 1:
            raise ValueError("threshold must be >= 1")
        if window_s <= 0:
            raise ValueError("window_s must be > 0")
        self.threshold = int(threshold)
        self.window_s = float(window_s)
        if services is None:
            self.services = dict(DEFAULT_LOGIN_SERVICES)
        elif hasattr(services, "items"):
            self.services = {int(port): str(name) for port, name in services.items()}
        else:
            # A port iterable is also useful for callers that want to configure
            # the allow-list without supplying display names.
            self.services = {int(port): str(port) for port in services}

    def detect(self, records):
        per_target = defaultdict(list)  # (src_ip, dst_ip, dst_port) -> [(ts, src_port)]
        for record in records:
            flags = record.get("tcp_flags")
            if (record.get("protocol") not in ("TCP", "HTTP", "DNS")
                    or flags is None or "S" not in str(flags) or "A" in str(flags)):
                continue
            try:
                dst_port = int(record.get("dst_port"))
                src_port = int(record.get("src_port"))
                ts = float(record["timestamp"])
            except (TypeError, ValueError, KeyError):
                continue
            src_ip = record.get("src_ip")
            dst_ip = record.get("dst_ip")
            if not src_ip or not dst_ip or dst_port not in self.services:
                continue
            per_target[(src_ip, dst_ip, dst_port)].append((ts, src_port))

        alerts = []
        for (src, dst, dst_port), packets in per_target.items():
            packets.sort()
            window = deque()               # (timestamp, source_port)
            port_counts = Counter()
            current = None

            for ts, src_port in packets:
                window.append((ts, src_port))
                port_counts[src_port] += 1
                while window and ts - window[0][0] > self.window_s:
                    _, old_port = window.popleft()
                    port_counts[old_port] -= 1
                    if port_counts[old_port] == 0:
                        del port_counts[old_port]

                distinct_attempts = len(port_counts)
                if distinct_attempts >= self.threshold:
                    if current is None:
                        current = {
                            "start": window[0][0],
                            "end": ts,
                            "peak": distinct_attempts,
                            "source_ports": set(port_counts),
                        }
                    else:
                        current["end"] = ts
                        current["peak"] = max(current["peak"], distinct_attempts)
                        current["source_ports"].update(port_counts)
                elif current is not None:
                    alerts.append(self._finish(src, dst, dst_port, current))
                    current = None

            if current is not None:
                alerts.append(self._finish(src, dst, dst_port, current))

        alerts.sort(key=lambda alert: alert["window_end"])
        return alerts

    def _finish(self, src, dst, dst_port, burst):
        duration = max(0.0, float(burst["end"]) - float(burst["start"]))
        total_attempts = len(burst["source_ports"])
        ratio = burst["peak"] / self.threshold
        severity = "high" if ratio >= 5 else "medium" if ratio >= 2 else "low"
        return make_alert(
            "brute_force", burst["start"], burst["end"], severity,
            src_ip=src, dst_ip=dst,
            evidence={
                "dst_port": dst_port,
                "service": self.services[dst_port],
                "peak_attempts_in_window": burst["peak"],
                "total_attempts": total_attempts,
                "attempts_per_second": round(total_attempts / max(duration, 1e-9), 3),
                "burst_duration_s": round(duration, 3),
            },
        )


class HorizontalScanDetector(BaseDetector):
    """Detect one source making unanswered SYN probes to many hosts on one port.

    A destination is counted only if the corresponding TCP SYN-ACK does not
    arrive within ``response_timeout_s``. HTTP/HTTPS ports are ignored by
    default because browsers routinely connect to many web servers in parallel.
    """

    name = "horizontal_scan"

    def __init__(self, threshold=DEFAULT_HORIZONTAL_SCAN_THRESHOLD,
                 window_s=DEFAULT_HORIZONTAL_SCAN_WINDOW_S,
                 response_timeout_s=DEFAULT_HORIZONTAL_SCAN_RESPONSE_TIMEOUT_S,
                 ignored_ports=None, ignored_sources=None):
        if threshold < 1:
            raise ValueError("threshold must be >= 1")
        if window_s <= 0:
            raise ValueError("window_s must be > 0")
        if response_timeout_s < 0:
            raise ValueError("response_timeout_s must be >= 0")
        self.threshold = int(threshold)
        self.window_s = float(window_s)
        self.response_timeout_s = float(response_timeout_s)
        configured_ignored_ports = (DEFAULT_HORIZONTAL_SCAN_IGNORED_PORTS
                                    if ignored_ports is None else ignored_ports)
        self.ignored_ports = {int(port) for port in configured_ignored_ports}
        self.ignored_sources = {str(ip) for ip in (ignored_sources or []) if ip}

    def detect(self, records):
        syns = []
        syn_acks = defaultdict(list)  # (src, dst, sport, dport) -> sorted timestamps
        for record in records:
            if record.get("protocol") not in ("TCP", "HTTP", "DNS"):
                continue
            flags = record.get("tcp_flags")
            if flags is None:
                continue
            flags = str(flags)
            try:
                ts = float(record["timestamp"])
                src_port = int(record.get("src_port"))
                dst_port = int(record.get("dst_port"))
            except (TypeError, ValueError, KeyError):
                continue
            src_ip = record.get("src_ip")
            dst_ip = record.get("dst_ip")
            if not src_ip or not dst_ip:
                continue

            if "S" in flags and "A" not in flags:
                if dst_port in self.ignored_ports or src_ip in self.ignored_sources:
                    continue
                syns.append((ts, src_ip, dst_ip, src_port, dst_port))
            elif "S" in flags and "A" in flags:
                syn_acks[(src_ip, dst_ip, src_port, dst_port)].append(ts)

        for timestamps in syn_acks.values():
            timestamps.sort()

        failed_by_source_port = defaultdict(list)  # (src_ip, dst_port) -> [(ts, dst_ip)]
        for ts, src, dst, src_port, dst_port in syns:
            # Match the exact reverse 4-tuple. A SYN-ACK only answers this
            # attempt when it comes from the probed endpoint to the source port.
            reverse_key = (dst, src, dst_port, src_port)
            replies = syn_acks.get(reverse_key, ())
            reply_index = bisect_left(replies, ts)
            answered = (reply_index < len(replies)
                        and replies[reply_index] - ts <= self.response_timeout_s)
            if not answered:
                failed_by_source_port[(src, dst_port)].append((ts, dst))

        alerts = []
        for (src, dst_port), packets in failed_by_source_port.items():
            packets.sort()
            window = deque()               # (timestamp, destination IP)
            dst_counts = Counter()
            current = None

            for ts, dst in packets:
                window.append((ts, dst))
                dst_counts[dst] += 1
                while window and ts - window[0][0] > self.window_s:
                    _, old_dst = window.popleft()
                    dst_counts[old_dst] -= 1
                    if dst_counts[old_dst] == 0:
                        del dst_counts[old_dst]

                distinct_destinations = len(dst_counts)
                if distinct_destinations >= self.threshold:
                    if current is None:
                        current = {
                            "start": window[0][0],
                            "end": ts,
                            "peak": distinct_destinations,
                            "destinations": set(dst_counts),
                        }
                    else:
                        current["end"] = ts
                        current["peak"] = max(current["peak"], distinct_destinations)
                        current["destinations"].update(dst_counts)
                elif current is not None:
                    alerts.append(self._finish(src, dst_port, current))
                    current = None

            if current is not None:
                alerts.append(self._finish(src, dst_port, current))

        alerts.sort(key=lambda alert: alert["window_end"])
        return alerts

    def _finish(self, src, dst_port, burst):
        duration = max(0.0, float(burst["end"]) - float(burst["start"]))
        ratio = burst["peak"] / self.threshold
        severity = "high" if ratio >= 5 else "medium" if ratio >= 2 else "low"
        return make_alert(
            "horizontal_scan", burst["start"], burst["end"], severity,
            src_ip=src,
            evidence={
                "dst_port": dst_port,
                "distinct_destinations": len(burst["destinations"]),
                "peak_in_window": burst["peak"],
                "duration": round(duration, 3),
            },
        )


def evaluate_brute_force(records, alerts):
    """Evaluate brute-force alerts by source IP against their tagged scenario."""
    actual_sources = {
        record["src_ip"] for record in records
        if record.get("_attack_type") == "brute_force" and record.get("src_ip")
    }
    flagged_sources = {
        alert.get("src_ip") for alert in alerts
        if alert.get("type") == "brute_force" and alert.get("src_ip")
    }
    true_positives = flagged_sources & actual_sources
    false_positives = flagged_sources - actual_sources
    false_negatives = actual_sources - flagged_sources
    return {
        "actual_sources": sorted(actual_sources),
        "flagged_sources": sorted(flagged_sources),
        "true_positives": sorted(true_positives),
        "false_positives": sorted(false_positives),
        "false_negatives": sorted(false_negatives),
        "precision": round(len(true_positives) / len(flagged_sources), 3)
                     if flagged_sources else None,
        "recall": round(len(true_positives) / len(actual_sources), 3)
                 if actual_sources else None,
    }


def evaluate_horizontal_scan(records, alerts):
    """Evaluate horizontal scans by source, isolating this attack's own labels.

    A labelled scenario may intentionally share a behavioural signature with
    another injected scenario (the baseline-anomaly fixture probes many hosts
    on port 445). Sources explicitly tagged for another attack are therefore
    outside this detector's evaluation sample rather than being treated as
    horizontal-scan positives or negatives.
    """
    actual_sources = {
        record["src_ip"] for record in records
        if record.get("_attack_type") == "horizontal_scan" and record.get("src_ip")
    }
    other_attack_sources = {
        record["src_ip"] for record in records
        if record.get("_attack_type") and record.get("_attack_type") != "horizontal_scan"
        and record.get("src_ip")
    }
    all_flagged_sources = {
        alert.get("src_ip") for alert in alerts
        if alert.get("type") == "horizontal_scan" and alert.get("src_ip")
    }
    flagged_sources = all_flagged_sources - other_attack_sources
    true_positives = flagged_sources & actual_sources
    false_positives = flagged_sources - actual_sources
    false_negatives = actual_sources - flagged_sources
    return {
        "actual_sources": sorted(actual_sources),
        "flagged_sources": sorted(flagged_sources),
        "excluded_other_attack_sources": sorted(other_attack_sources & all_flagged_sources),
        "true_positives": sorted(true_positives),
        "false_positives": sorted(false_positives),
        "false_negatives": sorted(false_negatives),
        "precision": round(len(true_positives) / len(flagged_sources), 3)
                     if flagged_sources else None,
        "recall": round(len(true_positives) / len(actual_sources), 3)
                 if actual_sources else None,
    }


# Beaconing defaults are intentionally conservative. DNS, NTP and mDNS are
# common sources of regular UDP traffic, but this detector currently counts
# only TCP connection starts because one UDP datagram is not necessarily a
# connection start.
DEFAULT_BEACONING_MIN_CONNECTIONS = 8
DEFAULT_BEACONING_MAX_CV = 0.1


class BeaconingDetector(BaseDetector):
    """Detect highly regular outgoing TCP connection starts to one endpoint.

    A group needs at least ``min_connections`` bare SYNs to the same
    destination IP and port. The mean inter-arrival gap must be 5..600
    seconds and the coefficient of variation of those gaps must be below
    ``max_cv``. UDP is intentionally not interpreted as connection starts:
    UDP is connectionless, and counting ordinary datagrams would make
    recurring applications or keep-alives ambiguous.

    ``allow_list`` contains trusted source or destination IPs that should not
    be evaluated. Multicast and broadcast destinations are always ignored.
    """

    name = "beaconing"

    def __init__(self, min_connections=DEFAULT_BEACONING_MIN_CONNECTIONS,
                 max_cv=DEFAULT_BEACONING_MAX_CV, allow_list=None):
        if min_connections < 2:
            raise ValueError("min_connections must be >= 2")
        if max_cv <= 0:
            raise ValueError("max_cv must be > 0")
        self.min_connections = int(min_connections)
        self.max_cv = float(max_cv)
        self.allow_list = {str(ip).strip() for ip in (allow_list or []) if str(ip).strip()}
    @staticmethod
    def _is_multicast_or_broadcast(destination):
        try:
            address = ipaddress.ip_address(str(destination))
        except ValueError:
            return False
        if address.is_multicast:
            return True
        if isinstance(address, ipaddress.IPv4Address):
            # Limited broadcast and the common directed-broadcast convention.
            # A subnet mask is not present in packet records, so .255 is a
            # conservative heuristic for directed broadcasts.
            return address == ipaddress.IPv4Address("255.255.255.255") or str(address).endswith(".255")
        return False

    def detect(self, records):
        groups = defaultdict(list)  # (src_ip, dst_ip, dst_port) -> timestamps
        for record in records:
            if record.get("protocol") not in ("TCP", "HTTP", "DNS"):
                continue
            flags = record.get("tcp_flags")
            if flags is None or "S" not in str(flags) or "A" in str(flags):
                continue
            src = record.get("src_ip")
            dst = record.get("dst_ip")
            if not src or not dst or src in self.allow_list or dst in self.allow_list:
                continue
            if self._is_multicast_or_broadcast(dst):
                continue
            try:
                dst_port = int(record.get("dst_port"))
                float_ts = float(record["timestamp"])
            except (TypeError, ValueError, KeyError):
                continue
            groups[(str(src), str(dst), dst_port)].append(float_ts)

        alerts = []
        for (src, dst, dst_port), timestamps in groups.items():
            timestamps.sort()
            connections = len(timestamps)
            if connections < self.min_connections:
                continue
            gaps = [timestamps[index] - timestamps[index - 1]
                    for index in range(1, connections)]
            if not gaps or any(gap < 0 for gap in gaps):
                continue
            mean_gap = sum(gaps) / len(gaps)
            if mean_gap < 5.0 or mean_gap > 600.0:
                continue
            variance = sum((gap - mean_gap) ** 2 for gap in gaps) / len(gaps)
            cv = math.sqrt(variance) / mean_gap if mean_gap > 0 else float("inf")
            if cv >= self.max_cv:
                continue

            ratio = connections / self.min_connections
            severity = "high" if ratio >= 5 else "medium" if ratio >= 2 else "low"
            alerts.append(make_alert(
                "beaconing", timestamps[0], timestamps[-1], severity,
                src_ip=src, dst_ip=dst,
                evidence={
                    "dst_port": dst_port,
                    "connections": connections,
                    "mean_gap_s": round(mean_gap, 3),
                    "cv": round(cv, 5),
                    "first_seen": timestamps[0],
                    "last_seen": timestamps[-1],
                },
            ))

        alerts.sort(key=lambda alert: alert["window_end"])
        return alerts


def evaluate_beaconing(records, alerts):
    """Evaluate beaconing by tagged source IP, ignoring other attack labels."""
    actual_sources = {
        record["src_ip"] for record in records
        if record.get("_attack_type") == "beaconing" and record.get("src_ip")
    }
    other_attack_sources = {
        record["src_ip"] for record in records
        if record.get("_attack_type") and record.get("_attack_type") != "beaconing"
        and record.get("src_ip")
    }
    all_flagged_sources = {
        alert.get("src_ip") for alert in alerts
        if alert.get("type") == "beaconing" and alert.get("src_ip")
    }
    flagged_sources = all_flagged_sources - other_attack_sources
    true_positives = flagged_sources & actual_sources
    false_positives = flagged_sources - actual_sources
    false_negatives = actual_sources - flagged_sources
    return {
        "actual_sources": sorted(actual_sources),
        "flagged_sources": sorted(flagged_sources),
        "excluded_other_attack_sources": sorted(other_attack_sources & all_flagged_sources),
        "true_positives": sorted(true_positives),
        "false_positives": sorted(false_positives),
        "false_negatives": sorted(false_negatives),
        "precision": round(len(true_positives) / len(flagged_sources), 3)
                     if flagged_sources else None,
        "recall": round(len(true_positives) / len(actual_sources), 3)
                 if actual_sources else None,
    }
