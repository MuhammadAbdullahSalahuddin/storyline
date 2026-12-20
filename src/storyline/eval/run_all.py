"""One command -> Baseline A vs Baseline B vs ML tables on train / val / held-out test.

    python src/storyline/eval/run_all.py --data data/generated2/alerts2.json
    # evasion: train on normal timing, evaluate on 20-minute pauses
    python src/storyline/eval/run_all.py --train-data data/generated2/alerts2.json \
        --data data/generated2/alerts2_pause20.json --out-dir results2_pause20
"""
import argparse
import json
import sys
from pathlib import Path

import joblib

if not __package__:
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from storyline.eval.compare import compare, comparison_table  # noqa: E402
from storyline.eval.metrics import evaluate  # noqa: E402
from storyline.models.chains import build_chains  # noqa: E402
from storyline.models.linker import parse_runs, split_alerts  # noqa: E402
from storyline.models.linker import run as run_linker
from storyline.models.scorer import score_chains, train_scorer  # noqa: E402

SCORE_THR = 0.5   # chain flag threshold, fixed in advance, never tuned on test (README 5.3)
KEEP = ("precision", "recall", "f1", "alert_reduction", "num_chains", "wrongly_merged")


def load(path):
    with open(path, encoding="utf-8-sig") as f:
        return json.load(f)
def composition(chains, flags, al):
    """Where flagged benign alerts come from: absorbed into attack chains vs scorer false positives."""
    by = {x["alert_id"]: x["run_id"] for x in al}
    out = {"attack_chains": 0, "benign_in_attack_chains": 0, "pure_benign_chains": 0,
           "benign_in_pure_benign": 0}
    for c, f in zip(chains, flags):
        if not f:
            continue
        n_att = sum(by[i] != "benign" for i in c)
        if n_att:
            out["attack_chains"] += 1
            out["benign_in_attack_chains"] += len(c) - n_att
        else:
            out["pure_benign_chains"] += 1
            out["benign_in_pure_benign"] += len(c)
    return out

def main(argv=None):
    p = argparse.ArgumentParser(description="Integration: comparison tables for all methods.")
    p.add_argument("--data", default="data/generated2/alerts2.json", help="alerts to evaluate on")
    p.add_argument("--train-data", default=None, help="train models here instead (evasion run)")
    p.add_argument("--out-dir", default="results2")
    p.add_argument("--window", type=int, default=30)
    p.add_argument("--train-runs", default="1-14")
    p.add_argument("--val-runs", default="15-18")
    p.add_argument("--test-runs", default="19-24")
    p.add_argument("--no-mlflow", action="store_true")
    a = p.parse_args(argv)
    tr, va, te = parse_runs(a.train_runs), parse_runs(a.val_runs), parse_runs(a.test_runs)

    eval_alerts = load(a.data)
    base_alerts = load(a.train_data) if a.train_data else eval_alerts
    base_splits = split_alerts(base_alerts, tr, va, te)
    splits = split_alerts(eval_alerts, tr, va, te)

    lin = run_linker(base_alerts, tr, va, te, a.window, f"{a.out_dir}/linker", verbose=False)
    results = {s: compare(al, window_min=a.window) for s, al in splits.items()}

    thrs = {}
    for kind, model in lin["models"].items():
        def chains_of(al, model=model):
            return build_chains(al, model, model.threshold, window_min=model.window_min)

        scorer = train_scorer(chains_of(base_splits["train"]), base_splits["train"])
        bv = base_splits["val"]                       # threshold chosen on validation only
        cb = chains_of(bv)
        pb = score_chains(scorer, cb, bv)
        thrs[kind] = max((x / 20 for x in range(1, 20)),
                         key=lambda t: evaluate(cb, bv, flagged=list(pb >= t))["f1"])
        Path(a.out_dir).mkdir(parents=True, exist_ok=True)
        joblib.dump({"scorer": scorer, "score_thr": thrs[kind]}, Path(a.out_dir) / f"scorer_{kind}.joblib")       

        for s, al in splits.items():
            ch = chains_of(al)
            flags = list(score_chains(scorer, ch, al) >= thrs[kind])
            results[s][f"ML {kind}"] = evaluate(ch, al, flagged=flags)
            if s == "test":
                print(f"{kind}: score_thr={thrs[kind]:.2f}", composition(ch, flags, al))
    out = Path(a.out_dir)
    out.mkdir(parents=True, exist_ok=True)
    text = []
    for s, res in results.items():
        label = "held-out test" if s == "test" else s
        text.append(f"\n[{label}]  alerts: {len(splits[s])}\n{comparison_table(res)}")
    text = "\n".join(text)
    print(text)
    (out / "comparison.txt").write_text(text)
    (out / "comparison.json").write_text(json.dumps(results, indent=2))

    if not a.no_mlflow:
        from storyline.tracking import log_run
        for kind, model in lin["models"].items():
            m = {f"{s}_{k}": r[f"ML {kind}"][k] for s, r in results.items() for k in KEEP}
            m["pair_val_f1"] = lin["metrics"][kind]["val"]["f1"]
            m["pair_test_f1"] = lin["metrics"][kind]["test"]["f1"]
            params = {"linker": kind, "window_min": a.window, "score_thr": thrs[kind],
                      "link_thr": round(model.threshold, 4),
                      "train_data": a.train_data or a.data}
            log_run(f"ml_{kind}", params, m, data_path=a.data, model=model)


if __name__ == "__main__":
    main()
