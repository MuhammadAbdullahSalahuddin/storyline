"""Comparison table: Baseline A vs Baseline B vs ML, scored by one evaluate()."""

import argparse
import json

from storyline.baselines.baseline_a import baseline_a
from storyline.baselines.baseline_b import baseline_b
from storyline.eval.metrics import evaluate


def comparison_table(results):
    """results: {method_name: evaluate() dict}. Returns the table as a string."""
    header = (
        f"{'Method':<12}{'Chains':>8}{'Reduction':>11}{'Recall':>8}"
        f"{'Precision':>11}{'F1':>8}{'Merged':>8}"
    )
    lines = [header, "-" * len(header)]
    for name, r in results.items():
        lines.append(
            f"{name:<12}{r['num_chains']:>8}{r['alert_reduction']:>11.3f}"
            f"{r['recall']:>8.3f}{r['precision']:>11.3f}{r['f1']:>8.3f}"
            f"{r['wrongly_merged']:>8}"
        )
    return "\n".join(lines)


def compare(alerts, ml=None, window_min=30):
    """Run both baselines. `ml` is an optional evaluate() dict for the ML approach."""
    results = {
        "Baseline A": evaluate(baseline_a(alerts, window_min=window_min), alerts),
        "Baseline B": evaluate(baseline_b(alerts), alerts),
    }
    if ml is not None:
        results["ML"] = ml
    return results


def compare_by_split(alerts, ml_by_split=None, window_min=30):
    """Compare on each split from the linker's split_alerts (split by attack run).

    Returns {split_name: (split_alerts, results)}. ml_by_split optionally maps
    split name to an evaluate() dict for the ML column.
    """
    from storyline.models.linker import split_alerts

    out = {}
    for name, al in split_alerts(alerts).items():
        ml = (ml_by_split or {}).get(name)
        out[name] = (al, compare(al, ml=ml, window_min=window_min))
    return out


def main(argv=None):
    p = argparse.ArgumentParser(description="Print the baseline comparison table")
    p.add_argument("--data", default="data/sample_alerts.json")
    p.add_argument("--window-min", type=float, default=30)
    p.add_argument("--by-split", action="store_true", help="one table per run-based split")
    args = p.parse_args(argv)
    with open(args.data, encoding="utf-8-sig") as f:
        alerts = json.load(f)
    print(f"Alerts: {len(alerts)}  (data: {args.data})")
    if not args.by_split:
        print(comparison_table(compare(alerts, window_min=args.window_min)))
        return
    for name, (al, res) in compare_by_split(alerts, window_min=args.window_min).items():
        n_attack = sum(1 for a in al if a["run_id"] != "benign")
        label = "held-out" if name == "test" else name
        print(f"\n[{label}] alerts: {len(al)}  attack: {n_attack}")
        print(comparison_table(res))


if __name__ == "__main__":
    main()
