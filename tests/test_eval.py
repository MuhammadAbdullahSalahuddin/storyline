import pytest

from storyline.eval.metrics import evaluate


def alert(i, run):
    return {"alert_id": i, "run_id": run}


ALERTS = [alert("a1", "run_01"), alert("a2", "run_01"),
          alert("a3", "run_02"), alert("a4", "benign")]


def test_two_chains_one_mixed():
    r = evaluate([["a1", "a2"], ["a3", "a4"]], ALERTS)
    assert r["num_chains"] == 2
    assert r["alert_reduction"] == pytest.approx(0.5)
    assert r["precision"] == pytest.approx(0.75)
    assert r["recall"] == pytest.approx(1.0)
    assert r["f1"] == pytest.approx(6 / 7)
    assert r["wrongly_merged"] == 1


def test_singletons_not_flagged():
    r = evaluate([["a1", "a2"], ["a3"], ["a4"]], ALERTS)
    assert r["num_chains"] == 3
    assert r["alert_reduction"] == pytest.approx(0.25)
    assert r["precision"] == pytest.approx(1.0)
    assert r["recall"] == pytest.approx(2 / 3)
    assert r["f1"] == pytest.approx(0.8)
    assert r["wrongly_merged"] == 0


def test_uncovered_alerts_become_singletons():
    r = evaluate([["a1", "a2"]], ALERTS)
    assert r["num_chains"] == 3
