import json
from pathlib import Path

from storyline.api import main as api
from storyline.models.chains import build_chains
from storyline.models.linker import train_linker
from storyline.models.scorer import train_scorer

ALERTS = json.loads((Path(__file__).parents[1] / "data/sample_alerts.json").read_text())


def test_chains_endpoint_partitions_alerts(monkeypatch):
    lin = train_linker(ALERTS, "logreg")
    sc = train_scorer(build_chains(ALERTS, lin, window_min=lin.window_min), ALERTS)
    monkeypatch.setattr(api, "_state", {"linker": lin, "scorer": sc, "score_thr": 0.5})
    out = api.chains(api.ChainsRequest(alerts=[api.Alert(**a) for a in ALERTS]))
    flat = [i for c in out["chains"] for i in c["alert_ids"]]
    assert sorted(flat) == sorted(a["alert_id"] for a in ALERTS)
    assert out["n_chains"] == len(out["chains"])
