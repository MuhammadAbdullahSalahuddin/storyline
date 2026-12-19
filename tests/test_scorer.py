import json
from pathlib import Path

from storyline.models.scorer import (
    chain_features,
    chain_label,
    eval_scorer,
    score_chain,
    train_scorer,
)

ALERTS = json.loads((Path(__file__).parents[1] / "data/sample_alerts.json").read_text())
BY_ID = {a["alert_id"]: a for a in ALERTS}


def truth_chains():
    g = {}
    for a in ALERTS:
        k = a["run_id"] if a["run_id"] != "benign" else a["alert_id"]
        g.setdefault(k, []).append(a["alert_id"])
    return list(g.values())


def test_label_and_features():
    run1 = ["a007", "a009", "a010"]
    assert chain_label(run1, BY_ID) == 1
    assert chain_label(["a001"], BY_ID) == 0
    f = chain_features(run1, BY_ID)
    assert f["n_tactics"] == 3 and f["has_persist"] == 1 and f["forward_frac"] == 1.0


def test_train_and_score():
    chains = truth_chains()
    m = train_scorer(chains, ALERTS)
    assert score_chain(m, ["a007", "a009", "a010"], ALERTS) > 0.5
    assert eval_scorer(m, chains, ALERTS)["recall"] == 1.0
