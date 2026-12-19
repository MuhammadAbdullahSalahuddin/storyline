"""Pair features v2 (pairs.py) for the linker, schema v2.

Every feature is computed from a field that Wazuh exports: rule.id, rule.level, rule.mitre.tactic,
rule.mitre.id (mitre_technique), rule.groups (rule_group), agent.name, user, timestamp, dest ip.

Original docstring follows.

Pair features for the linker (README 4.2, 6.1; proposal Section 6.1).

The linker answers one question for two alerts: "do these belong to the same
attack run?" This module turns a pair of alerts into numbers (features) and,
for training only, into a 0/1 label.

Rules this file follows:
  * run_id is the LABEL. It is read ONLY by pair_label(), never by pair_features().
  * pair_features() works on any two alerts in either order (it sorts them by time).
  * Missing host / user / dest_host never crashes and never counts as a match.
"""
from datetime import datetime

# Project stage order (README 4.1). "none" and unknown tactics have no stage.
STAGE = {"reconnaissance": 0, "execution": 1, "persistence": 2, "credential_access": 3}

# Fixed column order. The linker must build its matrix in exactly this order.
# The first seven are the README list; same_dest is an addition (see docs/features.md).
FEATURE_NAMES = [
    "same_host",       # both alerts are about the same machine
    "same_user",       # both alerts name the same user
    "target_is_host",  # A's network target equals B's host  (the proposal's "fix" clue)
    "gap_min",         # minutes between the alerts
    "stage_forward",   # B's attack stage is later than A's
    "same_source",     # both from wazuh / suricata / sysmon
    "level_diff",      # |rule_level A - rule_level B|
    "same_dest",       # both network alerts aimed at the same target
    "both_tactic",     # both alerts carry a real attack stage (not "none")
    "same_tactic",     # both alerts carry the same attack stage
    "stage_diff",      # B stage minus A stage (0 if either has no stage)
    "same_rule",       # same rule_id                         (rule.id)
    "same_technique",  # same ATT&CK technique id               (rule.mitre.id)
    "same_group",      # same rule group                        (rule.groups)
]


def _ts(alert):
    return datetime.fromisoformat(alert["timestamp"].replace("Z", "+00:00"))


def _same(x, y):
    """Equal and not null. Two missing values are NOT a match."""
    return int(x is not None and x == y)


def pair_features(a: dict, b: dict) -> dict:
    """Numeric features for one alert pair. Order of a, b does not matter."""
    if (_ts(b), str(b.get("alert_id"))) < (_ts(a), str(a.get("alert_id"))):
        a, b = b, a                      # tie-break on alert_id so equal timestamps are order-independent
    sa = STAGE.get(a.get("mitre_tactic"))
    sb = STAGE.get(b.get("mitre_tactic"))
    return {
        "same_host": _same(a.get("host"), b.get("host")),
        "same_user": _same(a.get("user"), b.get("user")),
        "target_is_host": _same(a.get("dest_host"), b.get("host")),
        "gap_min": (_ts(b) - _ts(a)).total_seconds() / 60.0,
        "stage_forward": int(sa is not None and sb is not None and sb > sa),
        "same_source": int(a.get("source") == b.get("source")),
        "level_diff": abs(int(a.get("rule_level") or 0) - int(b.get("rule_level") or 0)),
        "same_dest": _same(a.get("dest_host"), b.get("dest_host")),
        "both_tactic": int(sa is not None and sb is not None),
        "same_tactic": int(sa is not None and sa == sb),
        "stage_diff": (sb - sa) if (sa is not None and sb is not None) else 0,
        "same_rule": int(a.get("rule_id") is not None and a.get("rule_id") == b.get("rule_id")),
        "same_technique": _same(a.get("mitre_technique"), b.get("mitre_technique")),
        "same_group": _same(a.get("rule_group"), b.get("rule_group")),
    }


def candidate_pairs(alerts, window_min=30):
    """Yield (earlier, later) for every alert pair at most window_min apart.

    Comparing all pairs would explode (n^2), and alerts hours apart are almost
    never the same incident. Baseline A uses 30 min; keep that unless the team
    agrees otherwise. Note the evasion run (20-min pauses) fits inside 30 min only
    barely, so the window directly affects that experiment.
    """
    ordered = sorted(alerts, key=_ts)
    for i, a in enumerate(ordered):
        ta = _ts(a)
        for j in range(i + 1, len(ordered)):      # index loop: no list copy per alert
            b = ordered[j]
            if (_ts(b) - ta).total_seconds() / 60.0 > window_min:
                break
            yield a, b


def pair_label(a: dict, b: dict) -> int:
    """1 if both alerts belong to the SAME attack run, else 0. Training/eval only."""
    ra, rb = a.get("run_id"), b.get("run_id")
    return int(ra == rb and isinstance(ra, str) and ra.startswith("run_"))


def build_pair_dataset(alerts, window_min=30, with_labels=True):
    """Rows for the linker: ids, the features, and (optionally) the label.

    Call this SEPARATELY on the train, validation and test alert lists, never on
    all alerts at once, so no pair crosses a split boundary (README Section 5.1).
    """
    rows = []
    for a, b in candidate_pairs(alerts, window_min):
        row = {"alert_id_a": a["alert_id"], "alert_id_b": b["alert_id"]}
        row.update(pair_features(a, b))
        if with_labels:
            row["label"] = pair_label(a, b)
        rows.append(row)
    return rows


def to_matrix(rows):
    """(X, y) as plain lists, X columns in FEATURE_NAMES order. y is [] if unlabeled."""
    X = [[r[f] for f in FEATURE_NAMES] for r in rows]
    y = [r["label"] for r in rows] if rows and "label" in rows[0] else []
    return X, y
