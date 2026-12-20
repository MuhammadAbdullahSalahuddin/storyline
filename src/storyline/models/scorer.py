from datetime import datetime

import numpy as np
from sklearn.ensemble import RandomForestClassifier

ORDER = {"reconnaissance": 0, "execution": 1, "persistence": 2, "credential_access": 3}
FEATURES = ["n_alerts", "n_tactics", "has_cred", "has_persist", "crosses_hosts", "n_users",
            "max_level", "mean_level", "duration_min", "alerts_per_min", "forward_frac"]


def _ts(a):
    return datetime.fromisoformat(a["timestamp"])


def chain_label(chain, by_id):
    """Malicious if the chain contains at least one attack alert. Label only, never a feature."""
    return int(any(by_id[i]["run_id"] != "benign" for i in chain))


def chain_features(chain, by_id):
    al = sorted((by_id[i] for i in chain), key=_ts)
    tactics = [a["mitre_tactic"] for a in al]
    hosts = {a["host"] or a["dest_host"] for a in al} - {None}
    users = {a["user"] for a in al} - {None}
    levels = [a["rule_level"] for a in al]
    dur = (_ts(al[-1]) - _ts(al[0])).total_seconds() / 60
    stages = [ORDER[t] for t in tactics if t in ORDER]
    steps = list(zip(stages, stages[1:], strict=False))
    fwd = sum(b > a for a, b in steps) / len(steps) if steps else 0.0
    return {
        "n_alerts": len(al),
        "n_tactics": len({t for t in tactics if t in ORDER}),
        "has_cred": int("credential_access" in tactics),
        "has_persist": int("persistence" in tactics),
        "crosses_hosts": int(len(hosts) > 1),
        "n_users": len(users),
        "max_level": max(levels),
        "mean_level": float(np.mean(levels)),
        "duration_min": dur,
        "alerts_per_min": len(al) / max(dur, 1.0),
        "forward_frac": fwd,
    }


def _matrix(chains, by_id):
    rows = []
    for c in chains:
        f = chain_features(c, by_id)
        rows.append([f[k] for k in FEATURES])
    return np.array(rows, dtype=float)


def score_chains(model, chains, alerts):
    """Batch P(malicious) for many chains."""
    if not chains:
        return np.zeros(0)
    by_id = {a["alert_id"]: a for a in alerts}
    return _proba(model, _matrix(chains, by_id))


def train_scorer(chains, alerts, kind="rf"):
    by_id = {a["alert_id"]: a for a in alerts}
    X = _matrix(chains, by_id)
    y = np.array([chain_label(c, by_id) for c in chains])
    if kind == "xgboost":
        from xgboost import XGBClassifier
        pos = max(int(y.sum()), 1)
        clf = XGBClassifier(n_estimators=200, max_depth=4, learning_rate=0.1, random_state=42,
                            scale_pos_weight=(len(y) - pos) / pos, eval_metric="logloss")
    else:
        clf = RandomForestClassifier(n_estimators=300, class_weight="balanced", random_state=42)
    clf.fit(X, y)
    return {"clf": clf, "classes": set(y.tolist())}


def _proba(model, X):
    p = model["clf"].predict_proba(X)
    if p.shape[1] == 1:  # only one class seen in training
        return np.full(len(X), 1.0 if 1 in model["classes"] else 0.0)
    return p[:, 1]


def score_chain(model, chain, alerts):
    by_id = {a["alert_id"]: a for a in alerts}
    return float(_proba(model, _matrix([chain], by_id))[0])


def eval_scorer(model, chains, alerts, threshold=0.5):
    """Chain-level precision/recall/F1 for malicious chains."""
    by_id = {a["alert_id"]: a for a in alerts}
    y = np.array([chain_label(c, by_id) for c in chains])
    p = _proba(model, _matrix(chains, by_id))
    pred = p >= threshold
    tp = int(np.sum(pred & (y == 1)))
    fp = int(np.sum(pred & (y == 0)))
    fn = int(np.sum(~pred & (y == 1)))
    prec = tp / (tp + fp) if tp + fp else 0.0
    rec = tp / (tp + fn) if tp + fn else 0.0
    f1 = 2 * prec * rec / (prec + rec) if prec + rec else 0.0
    return {"precision": prec, "recall": rec, "f1": f1, "n_chains": len(chains), "n_pos": int(y.sum())}


def importances(model):
    return dict(zip(FEATURES, model["clf"].feature_importances_.round(3)))
