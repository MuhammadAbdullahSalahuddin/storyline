"""Baseline B: hand-written chained rules (no learning).

Each rule links alert A to a later alert B on the same host when A's rule_id
is in `src`, B's rule_id is in `dst`, and B follows A within `window_min`.
For network alerts the key is dest_host (the scan target). Alerts linked by
any rule end up in one chain (connected components); the rest are singletons.
Windows are fixed in advance and must not be tuned on held-out runs.
"""

from datetime import datetime, timedelta

RULES = [
    ("scan_then_exec", {"86601", "86602"}, {"92027", "92032"}, 30),
    ("exec_then_persist", {"92027", "92032"}, {"92300", "92301"}, 30),
    ("persist_then_cred", {"92300", "92301"}, {"92900", "92901"}, 60),
]


def _ts(alert):
    return datetime.fromisoformat(alert["timestamp"])


def _key(alert):
    return alert.get("host") or alert.get("dest_host")


def baseline_b(alerts, rules=RULES):
    ordered = sorted(alerts, key=lambda a: (_ts(a), a["alert_id"]))
    parent = {a["alert_id"]: a["alert_id"] for a in ordered}

    def find(x):
        while parent[x] != x:
            parent[x] = parent[parent[x]]
            x = parent[x]
        return x

    def union(x, y):
        rx, ry = find(x), find(y)
        if rx != ry:
            parent[ry] = rx

    by_key = {}
    for a in ordered:
        k = _key(a)
        if k is not None:
            by_key.setdefault(k, []).append(a)

    max_window = timedelta(minutes=max(r[3] for r in rules))
    for group in by_key.values():
        for j, b in enumerate(group):
            tb = _ts(b)
            for i in range(j - 1, -1, -1):
                a = group[i]
                gap = tb - _ts(a)
                if gap > max_window:
                    break
                for _name, src, dst, win in rules:
                    if (
                        a["rule_id"] in src
                        and b["rule_id"] in dst
                        and gap <= timedelta(minutes=win)
                    ):
                        union(a["alert_id"], b["alert_id"])

    chains = {}
    for a in ordered:
        chains.setdefault(find(a["alert_id"]), []).append(a["alert_id"])
    return list(chains.values())
