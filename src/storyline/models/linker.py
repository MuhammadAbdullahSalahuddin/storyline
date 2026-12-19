"""Stage A: the linker, v2 (linker.py). Uses pairs.py (14 features, schema v2).

Original docstring follows.

Stage A: the linker (team README 4.2 and 6.1; proposal Section 6.1).

Learns, from labeled examples, how likely it is that two alerts belong to the
SAME attack run. Abdullah's chains.py calls link_probability() and joins the
pairs that score above a threshold into chains.

Frozen contract (do not change without telling the team):

    train_linker(alerts, kind="logreg") -> model          kind: "logreg" | "xgboost"
    link_probability(model, a, b)       -> float in [0, 1]

Correctness rules this file follows (README Section 5):
  * Split by attack RUN, never by pair. Train 1-14, validation 15-18, test 19-24.
  * Pairs are built separately inside each split, so no pair crosses a boundary.
  * run_id is the label. It is never a feature (features come only from pairs.py).
  * Class imbalance is handled on the training set only (class weights).
  * The decision threshold is chosen on validation; test is scored once, at the end.
  * Metrics are precision, recall, F1 and PR-curve data. Never accuracy.
  * Seeds are fixed (seed=42), so the same input gives the same numbers.

Use it from other code (repo root, after pip install -r requirements.txt):
    from storyline.models.linker import train_linker, link_probability

Run it from the repo root (any of these):
    python src/storyline/models/linker.py --data data/generated2/alerts2.json
    python -m storyline.models.linker --data data/generated2/alerts2.json   (needs PYTHONPATH=src or pip install -e .)
"""
import argparse
import csv
import json
import sys
from bisect import bisect_left
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path

import numpy as np
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import average_precision_score, precision_recall_curve
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import StandardScaler

if not __package__:
    # Run as a plain script (python src/storyline/models/linker.py): put src/ on the path
    # so the storyline package can be imported without pip install -e .
    _SRC = str(Path(__file__).resolve().parents[2])
    if _SRC not in sys.path:
        sys.path.insert(0, _SRC)

from storyline.features.pairs import (  # noqa: E402
    FEATURE_NAMES,
    build_pair_dataset,
    pair_features,
    to_matrix,
)

SEED = 42
WINDOW_MIN = 30
DEFAULT_TRAIN, DEFAULT_VAL, DEFAULT_TEST = range(1, 15), range(15, 19), range(19, 25)


# --------------------------------------------------------------------------- model object
@dataclass
class LinkerModel:
    kind: str                 # "logreg" or "xgboost"
    estimator: object         # sklearn Pipeline (scaler + logistic regression) or XGBClassifier
    feature_names: list       # column order the estimator was trained with
    window_min: int = WINDOW_MIN
    threshold: float = 0.5    # decision threshold; main() sets it from the validation split


def _make_estimator(kind, n_pos, n_neg, seed):
    if kind == "logreg":
        # Scaling puts gap_min and level_diff on the same footing as the 0/1 features.
        return Pipeline([
            ("scale", StandardScaler()),
            ("clf", LogisticRegression(class_weight="balanced", max_iter=1000, random_state=seed)),
        ])
    if kind == "xgboost":
        try:
            from xgboost import XGBClassifier
        except ImportError as e:
            raise ImportError("xgboost is not installed: pip install xgboost") from e
        return XGBClassifier(
            n_estimators=200, max_depth=4, learning_rate=0.1, subsample=0.9,
            colsample_bytree=0.9, scale_pos_weight=n_neg / max(n_pos, 1),
            eval_metric="logloss", tree_method="hist", n_jobs=1, random_state=seed,
        )
    raise ValueError(f"kind must be 'logreg' or 'xgboost', got {kind!r}")


def _fit_rows(rows, kind, window_min=WINDOW_MIN, seed=SEED):
    """Fit on already-built pair rows (training split only)."""
    X, y = to_matrix(rows)
    y = np.asarray(y)
    n_pos, n_neg = int(y.sum()), int((y == 0).sum())
    if n_pos == 0 or n_neg == 0:
        raise ValueError(f"training pairs need both classes (positives={n_pos}, negatives={n_neg}); "
                         "check the train runs and the pair window")
    est = _make_estimator(kind, n_pos, n_neg, seed)
    est.fit(np.asarray(X, dtype=float), y)
    return LinkerModel(kind=kind, estimator=est, feature_names=list(FEATURE_NAMES), window_min=window_min)


# --------------------------------------------------------------------------- frozen contract
def train_linker(alerts: list[dict], kind: str = "logreg", *, window_min: int = WINDOW_MIN,
                 seed: int = SEED) -> LinkerModel:
    """Train on TRAINING alerts only (the split happens outside, in main())."""
    rows = build_pair_dataset(alerts, window_min)
    return _fit_rows(rows, kind, window_min, seed)


def link_probability(model: LinkerModel, a: dict, b: dict) -> float:
    """P(a and b belong to the same attack run). Alert order does not matter."""
    f = pair_features(a, b)
    x = np.asarray([[f[n] for n in model.feature_names]], dtype=float)
    return float(model.estimator.predict_proba(x)[0, 1])


def link_probabilities(model: LinkerModel, pairs) -> np.ndarray:
    """Batch version for chains.py: pairs is an iterable of (a, b). Much faster than a loop."""
    pairs = list(pairs)
    if not pairs:
        return np.zeros(0)
    X = np.asarray([[pair_features(a, b)[n] for n in model.feature_names] for a, b in pairs], dtype=float)
    return model.estimator.predict_proba(X)[:, 1]


def _score_rows(model, rows):
    if not rows:
        return np.zeros(0)
    X, _ = to_matrix(rows)
    return model.estimator.predict_proba(np.asarray(X, dtype=float))[:, 1]


def save_linker(model: LinkerModel, path):
    """Saved as a plain dict so unpickling never depends on how this module was launched."""
    import joblib
    joblib.dump({"kind": model.kind, "estimator": model.estimator, "feature_names": model.feature_names,
                 "window_min": model.window_min, "threshold": model.threshold}, path)


def load_linker(path) -> LinkerModel:
    import joblib
    return LinkerModel(**joblib.load(path))


# --------------------------------------------------------------------------- splitting by run
def _run_number(alert):
    rid = alert.get("run_id", "")
    return int(rid.split("_")[1]) if isinstance(rid, str) and rid.startswith("run_") else None


def _epoch(alert):
    return datetime.fromisoformat(alert["timestamp"].replace("Z", "+00:00")).timestamp()


def split_alerts(alerts, train_runs=DEFAULT_TRAIN, val_runs=DEFAULT_VAL, test_runs=DEFAULT_TEST):
    """Split by attack run. Returns {"train": [...], "val": [...], "test": [...]}.

    Attack alerts go with their run. Benign alerts have no run, so each benign alert follows
    the NEAREST attack alert in time. That keeps benign activity around an attack (including
    the trap and confusing alerts) in the same split as that attack, and it never lets a
    pair cross a split boundary. [inferred] team decision pending: README does not say how
    to split benign alerts. Attack alerts from runs in no split are dropped.
    """
    owner = {}
    for split, runs in (("train", train_runs), ("val", val_runs), ("test", test_runs)):
        for n in runs:
            if n in owner:
                raise ValueError(f"run {n} appears in two splits")
            owner[n] = split
    out = {"train": [], "val": [], "test": []}
    attack_times, benign = [], []
    for a in alerts:
        n = _run_number(a)
        if n is None:
            benign.append(a)
        elif n in owner:
            out[owner[n]].append(a)
            attack_times.append((_epoch(a), owner[n]))
    attack_times.sort()
    if not attack_times:
        raise ValueError("no attack alerts fall inside the requested runs")
    ts = [t for t, _ in attack_times]
    for b in benign:
        t = _epoch(b)
        i = bisect_left(ts, t)
        cands = [j for j in (i - 1, i) if 0 <= j < len(ts)]
        j = min(cands, key=lambda j: abs(ts[j] - t))
        out[attack_times[j][1]].append(b)
    for k in out:
        out[k].sort(key=_epoch)
    return out


def parse_runs(text):
    """'1-14' or '1,3,5-7' -> list of ints."""
    runs = []
    for part in text.split(","):
        part = part.strip()
        if "-" in part:
            lo, hi = part.split("-")
            runs += range(int(lo), int(hi) + 1)
        elif part:
            runs.append(int(part))
    return runs


# --------------------------------------------------------------------------- metrics
def pick_threshold(y, p):
    """Threshold that maximizes F1 on the given (validation) pairs. 0.5 if there are no positives."""
    y, p = np.asarray(y), np.asarray(p)
    if y.sum() == 0 or len(np.unique(p)) < 2:
        return 0.5
    prec, rec, thr = precision_recall_curve(y, p)
    f1 = 2 * prec[:-1] * rec[:-1] / np.maximum(prec[:-1] + rec[:-1], 1e-12)
    return float(thr[int(np.argmax(f1))])


def pair_metrics(y, p, threshold):
    y, p = np.asarray(y), np.asarray(p)
    pred = p >= threshold
    tp = int(np.sum(pred & (y == 1))); fp = int(np.sum(pred & (y == 0)))
    fn = int(np.sum(~pred & (y == 1))); tn = int(np.sum(~pred & (y == 0)))
    prec = tp / (tp + fp) if tp + fp else 0.0
    rec = tp / (tp + fn) if tp + fn else 0.0
    f1 = 2 * prec * rec / (prec + rec) if prec + rec else 0.0
    ap = float(average_precision_score(y, p)) if y.sum() > 0 else float("nan")
    return {"pairs": len(y), "positives": int(y.sum()), "threshold": round(float(threshold), 4),
            "precision": round(prec, 4), "recall": round(rec, 4), "f1": round(f1, 4),
            "avg_precision": round(ap, 4), "tp": tp, "fp": fp, "fn": fn, "tn": tn}


# --------------------------------------------------------------------------- reporting
def logreg_weights(model):
    """Learned weights on the original (unscaled) feature units, comparable to proposal 6.2."""
    sc, clf = model.estimator.named_steps["scale"], model.estimator.named_steps["clf"]
    coef_s = clf.coef_[0]
    coef_o = coef_s / sc.scale_
    intercept_o = float(clf.intercept_[0] - np.sum(coef_s * sc.mean_ / sc.scale_))
    return {"intercept": intercept_o,
            "weights": {n: float(w) for n, w in zip(model.feature_names, coef_o)},
            "weights_scaled": {n: float(w) for n, w in zip(model.feature_names, coef_s)}}


def print_weight_table(model):
    w = logreg_weights(model)
    print("\nLogistic regression, learned weights (original units; compare proposal 6.2: "
          "base -3.0, host +2.0, user +1.5, stage +1.0, -0.05/min)")
    print(f"  {'intercept':<16}{w['intercept']:>10.3f}")
    for n in model.feature_names:
        print(f"  {n:<16}{w['weights'][n]:>10.3f}   (per 1 std: {w['weights_scaled'][n]:+.3f})")


def print_xgb_importance(model):
    imp = model.estimator.feature_importances_
    print("\nXGBoost feature importance (gain share)")
    for n, v in sorted(zip(model.feature_names, imp), key=lambda t: -t[1]):
        print(f"  {n:<16}{v:>8.3f}")


def error_cases(alerts, rows, probs, threshold, k=4):
    """Real failure cases for the error-analysis section: worst false links and worst misses."""
    by = {a["alert_id"]: a for a in alerts}
    fmt = lambda a: f"{a['timestamp'][5:16]} {a['rule_id']:>5} {a['host'] or '->' + str(a['dest_host']):<14} {a['user'] or '-':<12} [{a['run_id']}]"
    fps = sorted([i for i, r in enumerate(rows) if probs[i] >= threshold and r["label"] == 0], key=lambda i: -probs[i])[:k]
    fns = sorted([i for i, r in enumerate(rows) if probs[i] < threshold and r["label"] == 1], key=lambda i: probs[i])[:k]
    lines = []
    for title, idx in (("FALSE LINKS (said same attack, was not)", fps), ("MISSED LINKS (same attack, said apart)", fns)):
        lines.append(f"\n{title}")
        for i in idx:
            r = rows[i]
            f = {n: (round(r[n], 1) if n == "gap_min" else r[n]) for n in FEATURE_NAMES}
            lines.append(f"  p={probs[i]:.2f}  {fmt(by[r['alert_id_a']])}  ->  {fmt(by[r['alert_id_b']])}")
            lines.append(f"          features: {f}")
    return "\n".join(lines)


def _write_pairs_csv(path, rows, probs):
    with open(path, "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(["alert_id_a", "alert_id_b", "probability"])    # the format Abdullah needs
        for r, p in zip(rows, probs):
            w.writerow([r["alert_id_a"], r["alert_id_b"], f"{p:.6f}"])


def _write_pr_csv(path, y, p):
    if np.sum(y) == 0:
        return
    prec, rec, thr = precision_recall_curve(y, p)
    with open(path, "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(["threshold", "precision", "recall"])
        for t, pr, rc in zip(list(thr) + [""], prec, rec):
            w.writerow([t, f"{pr:.6f}", f"{rc:.6f}"])


# --------------------------------------------------------------------------- main
def run(alerts, train_runs, val_runs, test_runs, window_min=WINDOW_MIN, out_dir=None, seed=SEED,
        kinds=("logreg", "xgboost"), verbose=True):
    """Full experiment. Returns {"metrics": {...}, "models": {...}}."""
    say = print if verbose else (lambda *a, **k: None)
    splits = split_alerts(alerts, train_runs, val_runs, test_runs)
    rows, y = {}, {}
    say(f"Window {window_min} min, seed {seed}")
    say(f"{'split':<7}{'alerts':>8}{'attack':>8}{'pairs':>9}{'positive':>10}{'pos %':>8}")
    for s, al in splits.items():
        rows[s] = build_pair_dataset(al, window_min)
        y[s] = np.asarray(to_matrix(rows[s])[1]) if rows[s] else np.zeros(0)
        n_att = sum(_run_number(a) is not None for a in al)
        pos = int(y[s].sum()); n = len(y[s])
        say(f"{s:<7}{len(al):>8}{n_att:>8}{n:>9}{pos:>10}{100 * pos / max(n, 1):>8.1f}")
    if y["train"].sum() == 0 or (y["train"] == 0).sum() == 0:
        raise ValueError("train split needs positive and negative pairs; generate more runs (generate.py)")

    metrics, models = {}, {}
    for kind in kinds:
        try:
            model = _fit_rows(rows["train"], kind, window_min, seed)
        except ImportError as e:
            say(f"\nSkipping {kind}: {e}")
            continue
        probs = {s: _score_rows(model, rows[s]) for s in rows}
        model.threshold = pick_threshold(y["val"], probs["val"])     # chosen on validation only
        models[kind] = model
        metrics[kind] = {s: pair_metrics(y[s], probs[s], model.threshold) for s in rows}
        metrics[kind]["test_at_0.5"] = pair_metrics(y["test"], probs["test"], 0.5)
        if out_dir:
            out = Path(out_dir); out.mkdir(parents=True, exist_ok=True)
            save_linker(model, out / f"linker_{kind}.joblib")
            for s in ("val", "test"):
                _write_pairs_csv(out / f"pair_probabilities_{kind}_{s}.csv", rows[s], probs[s])
                _write_pr_csv(out / f"pr_curve_{kind}_{s}.csv", y[s], probs[s])
        if kind == "logreg":
            metrics[kind]["weights"] = logreg_weights(model)
        if verbose:
            if kind == "logreg":
                print_weight_table(model)
            else:
                print_xgb_importance(model)

    say(f"\n{'model':<9}{'split':<8}{'thr':>6}{'prec':>8}{'recall':>8}{'F1':>8}{'AP':>8}{'pos':>7}")
    for kind, m in metrics.items():
        for s in ("train", "val", "test"):
            r = m[s]
            say(f"{kind:<9}{s:<8}{r['threshold']:>6.2f}{r['precision']:>8.3f}{r['recall']:>8.3f}"
                f"{r['f1']:>8.3f}{r['avg_precision']:>8.3f}{r['positives']:>7}")
    say("val = standard split; test = held-out runs (different techniques/hosts/users). "
        "A drop from val to test is expected: report it openly.")
    if "logreg" in models and verbose and len(rows["test"]):
        p = _score_rows(models["logreg"], rows["test"])
        print(error_cases(splits["test"], rows["test"], p, models["logreg"].threshold))
    if out_dir:
        with open(Path(out_dir) / "metrics.json", "w") as f:
            json.dump(metrics, f, indent=2)
        say(f"\nSaved models, pair probabilities, PR curves and metrics.json to {out_dir}")
    return {"metrics": metrics, "models": models}


def main(argv=None):
    p = argparse.ArgumentParser(description="Train and evaluate the StoryLine linker.")
    p.add_argument("--data", default="data/generated2/alerts2.json")
    p.add_argument("--window", type=int, default=WINDOW_MIN, help="pair window in minutes")
    p.add_argument("--train-runs", default="1-14")
    p.add_argument("--val-runs", default="15-18")
    p.add_argument("--test-runs", default="19-24")
    p.add_argument("--out-dir", default="results2/linker")
    p.add_argument("--seed", type=int, default=SEED)
    a = p.parse_args(argv)
    if not Path(a.data).exists():
        sys.exit(f"{a.data} not found. Generate it first (python src/storyline/ingest/generate.py --seed 42), "
                 "or pass --data data/sample_alerts.json --train-runs 1 --val-runs 2 --test-runs 3 for a smoke run.")
    alerts = json.load(open(a.data))
    run(alerts, parse_runs(a.train_runs), parse_runs(a.val_runs), parse_runs(a.test_runs),
        a.window, a.out_dir, a.seed)


if __name__ == "__main__":
    main()
