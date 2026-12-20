from datetime import datetime


def _ts(a: dict) -> datetime:
    return datetime.fromisoformat(a["timestamp"])


def build_chains(alerts, model, threshold=0.5, max_size=50,
                 window_min=120, min_avg=0.6, link_fn=None) -> list[list[str]]:
    """Union-find over alert pairs. Every alert appears in exactly one chain."""
    if link_fn is None:
        from storyline.models.linker import link_probability as link_fn
    al = sorted(alerts, key=_ts)
    parent = {a["alert_id"]: a["alert_id"] for a in al}
    size = {k: 1 for k in parent}

    def find(x):
        while parent[x] != x:
            parent[x] = parent[parent[x]]
            x = parent[x]
        return x

    ts = [_ts(a) for a in al]
    pairs = []
    for i in range(len(al)):
        for j in range(i + 1, len(al)):
            if (ts[j] - ts[i]).total_seconds() / 60 > window_min:
                break
            pairs.append((al[i], al[j]))
    if link_fn is None:
        from storyline.models.linker import link_probabilities
        probs = link_probabilities(model, pairs)
    else:
        probs = [link_fn(model, a, b) for a, b in pairs]
    edges = [(float(p), a["alert_id"], b["alert_id"])
             for (a, b), p in zip(pairs, probs) if p >= threshold]

    edges.sort(reverse=True)  # strongest links first, so the size cap drops weak ones
    accepted = []
    for p, u, v in edges:
        ru, rv = find(u), find(v)
        if ru != rv and size[ru] + size[rv] <= max_size:
            parent[rv] = ru
            size[ru] += size[rv]
            accepted.append((p, u))

    # drop components whose average accepted-link probability is below min_avg
    stats = {}
    for p, u in accepted:
        s = stats.setdefault(find(u), [0.0, 0])
        s[0] += p
        s[1] += 1
    weak = {r for r, (s, n) in stats.items() if s / n < min_avg}

    groups = {}
    for a in al:
        k = a["alert_id"]
        r = find(k)
        groups.setdefault(k if r in weak else r, []).append(k)
    return list(groups.values())
