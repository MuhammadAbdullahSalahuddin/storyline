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


def main(argv=None):
    p = argparse.ArgumentParser(description="Print the baseline comparison table")
    p.add_argument("--data", default="data/sample_alerts.json")
    p.add_argument("--window-min", type=float, default=30)
    args = p.parse_args(argv)
    with open(args.data, encoding="utf-8-sig") as f:
        alerts = json.load(f)
    print(f"Alerts: {len(alerts)}  (data: {args.data})")
    print(comparison_table(compare(alerts, window_min=args.window_min)))


if __name__ == "__main__":
    main()
