class BaseDetector:
    name = "base"

    def detect(self, records):
        """Takes the list of packet records, returns a list of alerts."""
        raise NotImplementedError


def make_alert(alert_type, window_start, window_end, severity,
               src_ip=None, dst_ip=None, evidence=None):
    return {
        "type": alert_type,
        "window_start": window_start,
        "window_end": window_end,
        "severity": severity,       # "low", "medium" or "high"
        "src_ip": src_ip,
        "dst_ip": dst_ip,
        "evidence": evidence or {}, # the numbers that caused the alert
    }