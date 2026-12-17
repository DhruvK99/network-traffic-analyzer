"""Rolling-buffer near-real-time analysis and pcap replay helpers.

The module is intentionally independent of main.py: a caller supplies its
existing run_analysis function, keeping the normal --pcap/--live/--synthetic
paths unchanged.
"""

import json
import os
import tempfile
import threading
import time
import uuid
from collections import deque

from correlator import correlate


class RollingPacketBuffer:
    """Thread-safe time-bounded buffer of packet records."""

    def __init__(self, buffer_seconds=120.0, clock=time.time):
        if buffer_seconds <= 0:
            raise ValueError("buffer_seconds must be > 0")
        self.buffer_seconds = float(buffer_seconds)
        self.clock = clock
        self._records = deque()
        self._latest_timestamp = None
        self._lock = threading.Lock()

    def _trim_locked(self, reference_time):
        cutoff = float(reference_time) - self.buffer_seconds
        while self._records and float(self._records[0]["timestamp"]) < cutoff:
            self._records.popleft()

    def append(self, record):
        try:
            timestamp = float(record["timestamp"])
        except (KeyError, TypeError, ValueError) as exc:
            raise ValueError("record must have a numeric timestamp") from exc
        item = dict(record)
        item["timestamp"] = timestamp
        with self._lock:
            if self._latest_timestamp is None or timestamp > self._latest_timestamp:
                self._latest_timestamp = timestamp
            reference = max(float(self.clock()), self._latest_timestamp)
            self._records.append(item)
            self._trim_locked(reference)

    def snapshot(self):
        with self._lock:
            if self._latest_timestamp is None:
                return []
            reference = max(float(self.clock()), self._latest_timestamp)
            self._trim_locked(reference)
            return [dict(record) for record in self._records]

    def __len__(self):
        with self._lock:
            return len(self._records)


class RollingAnalyzer:
    """Re-run an existing analysis function on a rolling copy of packet data."""

    def __init__(self, analysis_fn, output_path="analysis_result.json",
                 buffer_seconds=120.0, interval_seconds=5.0,
                 analysis_kwargs=None, clock=time.time):
        if interval_seconds <= 0:
            raise ValueError("interval_seconds must be > 0")
        self.analysis_fn = analysis_fn
        self.output_path = os.path.abspath(output_path)
        self.buffer = RollingPacketBuffer(buffer_seconds=buffer_seconds, clock=clock)
        self.buffer_seconds = float(buffer_seconds)
        self.interval_seconds = float(interval_seconds)
        self.analysis_kwargs = dict(analysis_kwargs or {})
        self._reported_keys = set()
        self._cumulative_alerts = []
        self._analysis_lock = threading.Lock()
        self._session_lock = threading.Lock()
        self.session_id = uuid.uuid4().hex
        self._session_started_at = float(clock())
        self._session_started_monotonic = time.monotonic()
        self._session_total_packets = 0
        self._session_total_bytes = 0
        self._session_protocol_counts = {}
        self._stop_event = threading.Event()
        self._worker = None
        self.error = None
        self.clock = clock

    @staticmethod
    def _alert_key(alert):
        dst_port = alert.get("dst_port")
        if dst_port is None and isinstance(alert.get("evidence"), dict):
            dst_port = alert["evidence"].get("dst_port")
        return (alert.get("type"), alert.get("src_ip"), alert.get("dst_ip"), dst_port)

    def ingest(self, record):
        """Add a packet to the rolling window and lifetime session counters."""
        self.buffer.append(record)
        try:
            packet_length = max(0, int(record.get("length", 0) or 0))
        except (TypeError, ValueError):
            packet_length = 0
        protocol = str(record.get("protocol") or "OTHER").upper()
        with self._session_lock:
            self._session_total_packets += 1
            self._session_total_bytes += packet_length
            self._session_protocol_counts[protocol] = (
                self._session_protocol_counts.get(protocol, 0) + 1
            )

    def _session_snapshot(self):
        with self._session_lock:
            total_packets = self._session_total_packets
            total_bytes = self._session_total_bytes
            protocol_counts = dict(self._session_protocol_counts)
        now = float(self.clock())
        elapsed = max(0.0, time.monotonic() - self._session_started_monotonic)
        return {
            "id": self.session_id,
            "started_at": self._session_started_at,
            "updated_at": now,
            "elapsed_seconds": round(elapsed, 1),
            "total_packets": total_packets,
            "total_bytes": total_bytes,
            "protocol_packet_counts": protocol_counts,
        }

    def analyze_once(self):
        """Analyze one buffer snapshot and atomically publish cumulative alerts."""
        with self._analysis_lock:
            records = self.buffer.snapshot()
            result = self.analysis_fn(records, **self.analysis_kwargs)
            result["live"] = True
            result["buffer_seconds"] = self.buffer_seconds
            # summary remains a rolling-window view. Session counters below
            # deliberately accumulate every captured record, even after the
            # corresponding packet ages out of the rolling buffer.
            result["session"] = self._session_snapshot()

            existing_alert_indices = {
                self._alert_key(alert): index
                for index, alert in enumerate(self._cumulative_alerts)
            }
            for alert in result.get("alerts", []):
                key = self._alert_key(alert)
                if key in existing_alert_indices:
                    # An ongoing sliding-window attack moves its window
                    # forward on each analysis. Update the existing entry so
                    # it stays one alert instead of adding duplicates.
                    self._cumulative_alerts[existing_alert_indices[key]] = dict(alert)
                    continue
                self._reported_keys.add(key)
                existing_alert_indices[key] = len(self._cumulative_alerts)
                self._cumulative_alerts.append(dict(alert))

            self._cumulative_alerts.sort(
                key=lambda alert: (float(alert.get("window_end", 0.0)),
                                   float(alert.get("window_start", 0.0)))
            )
            # Indices must address the cumulative alert list, not the latest
            # interval's subset. Do not mutate any detector-produced alert.
            result["alerts"] = [dict(alert) for alert in self._cumulative_alerts]
            result["incidents"] = correlate(
                result["alerts"],
                gap_s=float(self.analysis_kwargs.get("correlation_gap", 60.0)),
            )
            result["session"]["alert_count"] = len(result["alerts"])
            result["session"]["incident_count"] = len(result["incidents"])
            atomic_write_json(self.output_path, result)
            return result

    def start_periodic(self):
        if self._worker is not None and self._worker.is_alive():
            return
        self._stop_event.clear()
        self.error = None
        # Publish an immediate result so a result file exists before the first interval.
        self.analyze_once()

        def loop():
            while not self._stop_event.wait(self.interval_seconds):
                try:
                    self.analyze_once()
                except Exception as exc:  # surface worker errors to the caller
                    self.error = exc
                    self._stop_event.set()
                    break

        self._worker = threading.Thread(target=loop, name="rolling-analysis", daemon=True)
        self._worker.start()

    def stop_periodic(self, final_analysis=True):
        self._stop_event.set()
        if self._worker is not None:
            self._worker.join(timeout=5.0)
            if self._worker.is_alive() and self.error is None:
                self.error = RuntimeError(
                    "rolling analysis worker did not stop within 5 seconds"
                )
            self._worker = None
        if self.error is not None:
            error = self.error
            self.error = None
            raise RuntimeError(f"rolling analysis worker failed: {error}") from error
        return self.analyze_once() if final_analysis else None


def atomic_write_json(path, value):
    """Write JSON to a same-directory temporary file then replace atomically."""
    destination = os.path.abspath(path)
    parent = os.path.dirname(destination) or "."
    os.makedirs(parent, exist_ok=True)
    temp_path = None
    try:
        with tempfile.NamedTemporaryFile(
                mode="w", encoding="utf-8", dir=parent,
                prefix="." + os.path.basename(destination) + ".",
                suffix=".tmp", delete=False) as stream:
            temp_path = stream.name
            json.dump(value, stream, indent=2)
            stream.flush()
            os.fsync(stream.fileno())
        # Live mode is commonly run with sudo for packet capture while Flask
        # runs as the ordinary user. Ensure every replacement stays readable
        # by that dashboard process rather than inheriting root-only defaults.
        os.chmod(temp_path, 0o644)
        os.replace(temp_path, destination)
        temp_path = None
    finally:
        if temp_path and os.path.exists(temp_path):
            try:
                os.unlink(temp_path)
            except OSError:
                pass


def replay_records(records, on_record, speed=1.0, stop_event=None,
                  sleep_fn=time.sleep, wall_clock=time.time,
                  monotonic_clock=time.monotonic):
    """Feed parsed pcap records at their original relative timing / speed.

    Timestamps are remapped onto the current wall clock while preserving the
    scaled gaps. This makes the replay use the same time-window semantics as a
    live capture and lets the rolling buffer expire records normally.
    """
    if speed <= 0:
        raise ValueError("speed must be > 0")
    ordered = sorted(records, key=lambda record: float(record.get("timestamp", 0.0)))
    if not ordered:
        return 0
    first_timestamp = float(ordered[0]["timestamp"])
    wall_start = float(wall_clock())
    monotonic_start = float(monotonic_clock())
    count = 0
    for record in ordered:
        if stop_event is not None and stop_event.is_set():
            break
        original_offset = float(record["timestamp"]) - first_timestamp
        scaled_offset = max(0.0, original_offset / float(speed))
        delay = scaled_offset - (float(monotonic_clock()) - monotonic_start)
        if delay > 0:
            sleep_fn(delay)
        if stop_event is not None and stop_event.is_set():
            break
        replayed = dict(record)
        replayed["timestamp"] = wall_start + scaled_offset
        on_record(replayed)
        count += 1
    return count


def start_scapy_capture(analyzer, interface=None):
    """Start continuous Scapy sniffing in a worker thread; return stop handles."""
    stop_event = threading.Event()
    errors = []

    def worker():
        try:
            from scapy.all import sniff
            # A timeout lets us observe Ctrl+C/stop_event even during quiet traffic.
            while not stop_event.is_set():
                sniff(
                    iface=interface,
                    prn=lambda packet: _ingest_scapy_packet(analyzer, packet),
                    store=False,
                    timeout=1,
                )
        except Exception as exc:
            errors.append(exc)
            stop_event.set()

    thread = threading.Thread(target=worker, name="scapy-rolling-capture", daemon=True)
    thread.start()
    return stop_event, thread, errors


def _ingest_scapy_packet(analyzer, packet):
    # Reuse the exact parser used by --live and --pcap.
    from capture import _parse_scapy_packet
    record = _parse_scapy_packet(packet)
    if record:
        analyzer.ingest(record)
