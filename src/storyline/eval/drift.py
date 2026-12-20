"""Drift check: Population Stability Index (PSI) on label-free features.

    python src/storyline/eval/drift.py --ref data/generated2/alerts2.json --new data/generated2/alerts2_pause20.json
    python src/storyline/eval/drift.py     # no --new: train split vs held-out test split of the ref file

PSI < 0.10 stable, 0.10-0.25 moderate shift, > 0.25 major shift (rule of thumb).
"""
import argparse
import json
import sys
from collections import Counter
from pathlib import Path

import numpy as np

if not __package__:
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from storyline.features.pairs import _ts, candidate_pairs  # noqa: E402
from storyline.models.linker import split_alerts  # noqa: E402

EPS = 1e-4


def _psi_from_shares(p, q):
    p, q = np.clip(p, EPS, None), np.clip(q, EPS, None)
    return float(np.sum((q - p) * np.log(q / p)))


def psi(ref, new, bins=10):
    """PSI for a numeric feature. Bin edges are the reference deciles."""
    ref, new = np.asarray(ref, float), np.asarray(new, float)
    if len(ref) == 0 or len(new) == 0:
        return float("nan")
    edges = np.unique(np.quantile(ref, np.linspace(0, 1, bins + 1)))
    if len(edges) < 2:
        return 0.0
    edges[0], edges[-1] = -np.inf, np.inf
    p = np.histogram(ref, edges)[0] / len(ref)
    q = np.histogram(new, edges)[0] / len(new)
    return _psi_from_shares(p, q)


def psi_cat(ref, new):
    """PSI for a categorical feature (share of each category)."""
    if not ref or not new:
        return float("nan")
    cr, cn = Counter(ref), Counter(new)
    cats = sorted(set(cr) | set(cn))
    p = np.array([cr[c] for c in cats], float) / len(ref)
    q = np.array([cn[c] for c in cats], float) / len(new)
    return _psi_from_shares(p, q)


def gaps(alerts, window, min_level=0):
    sel = [x for x in alerts if x["rule_level"] >= min_level]
    return [(_ts(b) - _ts(a)).total_seconds() / 60.0 for a, b in candidate_pairs(sel, window)]


def verdict(v):
    if v != v:
        return "n/a (no data)"
    return "stable" if v < 0.10 else "moderate shift" if v < 0.25 else "MAJOR shift"


def load(path):
    with open(path, encoding="utf-8-sig") as f:
        return json.load(f)


def main(argv=None):
    p = argparse.ArgumentParser(description="PSI drift check on label-free features.")
    p.add_argument("--ref", default="data/generated2/alerts2.json")
    p.add_argument("--new", default=None, help="omit to compare the ref file's train vs test split")
    p.add_argument("--window", type=int, default=30)
    p.add_argument("--min-level", type=int, default=9, help="severity cut for 'serious alerts'")
    a = p.parse_args(argv)
    ref = load(a.ref)
    if a.new:
        new = load(a.new)
    else:
        s = split_alerts(ref)
        ref, new = s["train"], s["test"]
    rows = [
        ("pair gap_min, all alerts", psi(gaps(ref, a.window), gaps(new, a.window))),
        (f"pair gap_min, level>={a.min_level}",
         psi(gaps(ref, a.window, a.min_level), gaps(new, a.window, a.min_level))),
        ("rule_id mix", psi_cat([x["rule_id"] for x in ref], [x["rule_id"] for x in new])),
    ]
    print(f"reference: {len(ref)} alerts   new: {len(new)} alerts")
    for name, v in rows:
        print(f"  {name:<28}PSI {v:6.3f}   {verdict(v)}")


if __name__ == "__main__":
    main()
