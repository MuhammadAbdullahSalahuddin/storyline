import json
from pathlib import Path

import pytest

from storyline.baselines.baseline_b import baseline_b
from storyline.eval.metrics import evaluate

SAMPLE = Path(__file__).resolve().parent.parent / "data" / "sample_alerts.json"


def mk(i, hhmm, host, dest_host, rule_id, run):
    return {
        "alert_id": i,
        "timestamp": f"2026-03-10T{hhmm}:00Z",
        "source": "sysmon",
        "host": host,
        "dest_host": dest_host,
        "user": None,
        "rule_id": rule_id,
        "rule_level": 5,
        "mitre_tactic": "none",
        "description": "",
        "mitre_technique": None,
        "rule_group": None,
        "run_id": run,
    }


ALERTS = [
    mk("s1", "10:00", None, "WS01", "86601", "run_01"),
    mk("p1", "10:07", "WS01", None, "92027", "run_01"),
    mk("r1", "10:12", "WS01", None, "92300", "run_01"),
    mk("b1", "10:10", "WS01", None, "530", "benign"),
    mk("c1", "11:00", "WS01", None, "92900", "run_01"),
    mk("s2", "09:00", None, "WS09", "86602", "run_02"),
    mk("p2", "14:00", "SRV02", None, "92027", "benign"),
    mk("r2", "14:05", "SRV02", None, "92301", "benign"),
    mk("r3", "08:00", "WS05", None, "92300", "benign"),
    mk("p3", "08:10", "WS05", None, "92027", "benign"),
    mk("p4", "13:00", "WS06", None, "92027", "run_03"),
    mk("r4", "13:45", "WS06", None, "92300", "run_03"),
]

EXPECTED = [
    ["s1", "p1", "r1", "c1"],
    ["b1"],
    ["s2"],
    ["p2", "r2"],
    ["r3"],
    ["p3"],
    ["p4"],
    ["r4"],
]


def as_set(chains):
    return {tuple(c) for c in chains}


def test_chains_exact():
    assert as_set(baseline_b(ALERTS)) == as_set(EXPECTED)


def test_input_order_does_not_matter():
    assert as_set(baseline_b(list(reversed(ALERTS)))) == as_set(EXPECTED)


def test_wrong_order_and_window_not_linked():
    chains = as_set(baseline_b(ALERTS))
    assert ("r3",) in chains and ("p3",) in chains
    assert ("p4",) in chains and ("r4",) in chains


def test_baseline_b_scored_by_evaluate():
    r = evaluate(baseline_b(ALERTS), ALERTS)
    assert r["num_chains"] == 8
    assert r["alert_reduction"] == pytest.approx(1 / 3)
    assert r["precision"] == pytest.approx(4 / 6)
    assert r["recall"] == pytest.approx(4 / 7)
    assert r["f1"] == pytest.approx(8 / 13)
    assert r["wrongly_merged"] == 0


def test_sample_alerts_each_alert_in_exactly_one_chain():
    with open(SAMPLE, encoding="utf-8-sig") as f:
        alerts = json.load(f)
    ids = [i for c in baseline_b(alerts) for i in c]
    assert sorted(ids) == sorted(a["alert_id"] for a in alerts)
