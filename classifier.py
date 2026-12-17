"""
classifier.py
--------------
Takes a list of packet records (from capture.py) and computes aggregate
traffic statistics: protocol distribution, top talkers, bandwidth over time,
and per-device breakdowns. This is what feeds the dashboard's charts.

"""

from collections import defaultdict, Counter


class TrafficStats:
    def __init__(self, packet_records):
        self.records = packet_records
        self._compute()

    def _compute(self):
        self.total_packets = len(self.records)
        self.total_bytes = sum(r["length"] for r in self.records)

        # Protocol distribution
        self.protocol_packet_counts = Counter(r["protocol"] for r in self.records)
        self.protocol_byte_counts = defaultdict(int)
        for r in self.records:
            self.protocol_byte_counts[r["protocol"]] += r["length"]

        # Top talkers (by source IP): packet count and byte count
        self.talker_packet_counts = Counter(r["src_ip"] for r in self.records)
        self.talker_byte_counts = defaultdict(int)
        for r in self.records:
            self.talker_byte_counts[r["src_ip"]] += r["length"]

        # Per (src_ip, dst_ip) conversation byte counts -- useful for "who is
        # talking to whom the most"
        self.conversation_bytes = defaultdict(int)
        for r in self.records:
            key = (r["src_ip"], r["dst_ip"])
            self.conversation_bytes[key] += r["length"]

        # Bandwidth over time, bucketed into 1-second windows
        self.bandwidth_timeline = self._compute_bandwidth_timeline(bucket_seconds=1)

        # Port usage (destination ports are usually the "service" being used)
        self.dest_port_counts = Counter(
            r["dst_port"] for r in self.records if r["dst_port"] is not None
        )

    def _compute_bandwidth_timeline(self, bucket_seconds=1):
        if not self.records:
            return []
        min_t = min(r["timestamp"] for r in self.records)
        buckets = defaultdict(int)
        for r in self.records:
            bucket_idx = int((r["timestamp"] - min_t) // bucket_seconds)
            buckets[bucket_idx] += r["length"]
        max_bucket = max(buckets.keys())
        timeline = []
        for i in range(max_bucket + 1):
            timeline.append({
                "bucket_start_offset_s": i * bucket_seconds,
                "bytes": buckets.get(i, 0),
            })
        return timeline

    def top_talkers(self, n=10, by="bytes"):
        counts = self.talker_byte_counts if by == "bytes" else self.talker_packet_counts
        return sorted(counts.items(), key=lambda kv: kv[1], reverse=True)[:n]

    def top_conversations(self, n=10):
        return sorted(self.conversation_bytes.items(), key=lambda kv: kv[1], reverse=True)[:n]

    def summary(self):
        """Returns a JSON-serializable summary dict, used by dashboard.py
        and main.py."""
        return {
            "total_packets": self.total_packets,
            "total_bytes": self.total_bytes,
            "protocol_packet_counts": dict(self.protocol_packet_counts),
            "protocol_byte_counts": dict(self.protocol_byte_counts),
            "top_talkers_by_bytes": [
                {"ip": ip, "bytes": b} for ip, b in self.top_talkers(10, by="bytes")
            ],
            "top_talkers_by_packets": [
                {"ip": ip, "packets": p} for ip, p in self.top_talkers(10, by="packets")
            ],
            "top_conversations": [
                {"src": src, "dst": dst, "bytes": b}
                for (src, dst), b in self.top_conversations(10)
            ],
            "bandwidth_timeline": self.bandwidth_timeline,
            "top_dest_ports": [
                {"port": port, "count": count}
                for port, count in self.dest_port_counts.most_common(10)
            ],
        }
