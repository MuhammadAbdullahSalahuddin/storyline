"""Baseline A: group alerts on the same host within a time window.

Grouping key = host, or dest_host when host is null (network alerts).
A chain continues while the gap to the previous alert on that key is
<= window_min minutes. Alerts with no host and no dest_host are singletons.
"""

from datetime import datetime, timedelta


def _ts(alert):
    return datetime.fromisoformat(alert["timestamp"])


def baseline_a(alerts, window_min=30):
    window = timedelta(minutes=window_min)
    ordered = sorted(alerts, key=lambda a: (_ts(a), a["alert_id"]))
    open_chains = {}  # key -> (last_timestamp, list_of_ids)
    chains = []
    for a in ordered:
        key = a.get("host") or a.get("dest_host")
        if key is None:
            chains.append([a["alert_id"]])
            continue
        ts = _ts(a)
        current = open_chains.get(key)
        if current is not None and ts - current[0] <= window:
            current[1].append(a["alert_id"])
            open_chains[key] = (ts, current[1])
        else:
            ids = [a["alert_id"]]
            chains.append(ids)
            open_chains[key] = (ts, ids)
    return chains
