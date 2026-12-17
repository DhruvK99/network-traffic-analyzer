"""Correlate network alerts into incidents without mutating the alerts."""


_SEVERITY_RANK = {"low": 0, "medium": 1, "high": 2}
_SEVERITY_NAME = {value: key for key, value in _SEVERITY_RANK.items()}


def correlate(alerts, gap_s=60.0):
    """Group alerts into incidents using shared IPs and near-in-time windows.

    A union-find structure makes links transitive: if A is close to B and B is
    close to C, all three alerts belong to the same incident even when A and C
    do not directly share an IP or satisfy the time-gap rule.
    """
    if gap_s < 0:
        raise ValueError("gap_s must be >= 0")
    count = len(alerts)
    if count == 0:
        return []

    parent = list(range(count))
    rank = [0] * count

    def find(item):
        while parent[item] != item:
            parent[item] = parent[parent[item]]
            item = parent[item]
        return item

    def union(left, right):
        root_left = find(left)
        root_right = find(right)
        if root_left == root_right:
            return
        if rank[root_left] < rank[root_right]:
            parent[root_left] = root_right
        elif rank[root_left] > rank[root_right]:
            parent[root_right] = root_left
        else:
            parent[root_right] = root_left
            rank[root_left] += 1

    def alert_times(alert):
        start = alert.get("window_start", alert.get("window_end", 0.0))
        end = alert.get("window_end", start)
        start = float(start if start is not None else 0.0)
        end = float(end if end is not None else start)
        return min(start, end), max(start, end)

    ip_sets = []
    intervals = []
    for alert in alerts:
        ip_sets.append({str(alert[key]) for key in ("src_ip", "dst_ip")
                         if alert.get(key) not in (None, "")})
        intervals.append(alert_times(alert))

    for left in range(count):
        if not ip_sets[left]:
            continue
        left_start, left_end = intervals[left]
        for right in range(left + 1, count):
            if not (ip_sets[left] & ip_sets[right]):
                continue
            right_start, right_end = intervals[right]
            if left_end < right_start:
                gap = right_start - left_end
            elif right_end < left_start:
                gap = left_start - right_end
            else:
                gap = 0.0
            if gap <= gap_s:
                union(left, right)

    components = {}
    for index in range(count):
        components.setdefault(find(index), []).append(index)

    ordered_components = sorted(
        components.values(),
        key=lambda indices: (min(intervals[i][0] for i in indices), min(indices)),
    )
    incidents = []
    for incident_number, indices in enumerate(ordered_components, start=1):
        ordered_indices = sorted(
            indices,
            key=lambda i: (intervals[i][0], intervals[i][1], i),
        )
        entities = sorted(set().union(*(ip_sets[i] for i in ordered_indices)))
        alert_types = []
        for index in ordered_indices:
            alert_type = str(alerts[index].get("type", "unknown"))
            if alert_type not in alert_types:
                alert_types.append(alert_type)

        highest_rank = max(
            (_SEVERITY_RANK.get(str(alerts[i].get("severity", "low")).lower(), 0)
             for i in ordered_indices),
            default=0,
        )
        if len(alert_types) >= 2:
            highest_rank = min(highest_rank + 1, _SEVERITY_RANK["high"])
        severity = _SEVERITY_NAME[highest_rank]
        start = min(intervals[i][0] for i in ordered_indices)
        end = max(intervals[i][1] for i in ordered_indices)
        type_path = " -> ".join(alert_types)
        if entities:
            entity_text = ", ".join(entities)
            summary = f"Incident links {type_path} alerts involving {entity_text}."
        else:
            summary = f"Incident links {type_path} alerts without a known IP entity."

        incidents.append({
            "id": f"INC-{incident_number:03d}",
            "entities": entities,
            "alert_types": alert_types,
            "alert_indices": ordered_indices,
            "start": start,
            "end": end,
            "severity": severity,
            "summary": summary,
        })

    return incidents
