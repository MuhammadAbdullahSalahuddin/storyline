import json
from pathlib import Path

import pytest

from storyline.baselines.baseline_a import baseline_a
from storyline.eval.metrics import evaluate

SAMPLE = Path(__file__).resolve().parent.parent / "data" / "sample_alerts.json"


def mk(i, hhmm, host, dest_host, run, tactic="none"):
    return {
        "alert_id": i,
        "timestamp": f"2026-03-10T{hhmm}:00Z",
        "source": "wazuh",
        "host": host,
        "dest_host": dest_host,
        "user": None,
        "rule_id": "0",
        "rule_level": 3,
        "mitre_tactic": tactic,
        "description": "",
        "mitre_technique": None,
        "rule_group": None,
        "run_id": run,
    }


ALERTS = [
    mk("a01", "10:00", None, "WS01", "run_01", "reconnaissance"),
    mk("a02", "10:07", "WS01", None, "run_01", "execution"),
    mk("a03", "10:12", "WS01", None, "run_01", "persistence"),
    mk("a04", "10:10", "WS01", None, "benign"),
    mk("a05", "14:00", None, "SRV02", "run_02", "reconnaissance"),
    mk("a06", "14:05", "SRV02", None, "run_02", "execution"),
    mk("a07", "14:50", "SRV02", None, "run_02", "credential_access"),
    mk("a08", "09:00", "WS03", None, "benign"),
    mk("a09", "09:20", "WS03", None, "benign"),
    mk("a10", "16:00", "WS01", None, "benign"),
]

EXPECTED_30 = [
    ["a08", "a09"],
    ["a01", "a02", "a04", "a03"],
    ["a05", "a06"],
    ["a07"],
    ["a10"],
]


def as_set(chains):
    return {tuple(c) for c in chains}


def test_window_30():
    assert as_set(baseline_a(ALERTS)) == as_set(EXPECTED_30)


def test_input_order_does_not_matter():
    assert as_set(baseline_a(list(reversed(ALERTS)))) == as_set(EXPECTED_30)


def test_window_120_joins_late_alert():
    expected = [
        ["a08", "a09"],
        ["a01", "a02", "a04", "a03"],
        ["a05", "a06", "a07"],
        ["a10"],
    ]
    assert as_set(baseline_a(ALERTS, window_min=120)) == as_set(expected)


def test_alert_without_host_is_singleton():
    a = mk("x1", "10:00", None, None, "benign")
    assert baseline_a([a]) == [["x1"]]


def test_baseline_a_scored_by_evaluate():
    r = evaluate(baseline_a(ALERTS), ALERTS)
    assert r["num_chains"] == 5
    assert r["alert_reduction"] == pytest.approx(0.5)
    assert r["precision"] == pytest.approx(5 / 8)
    assert r["recall"] == pytest.approx(5 / 6)
    assert r["f1"] == pytest.approx(5 / 7)
    assert r["wrongly_merged"] == 1


def test_sample_alerts_each_alert_in_exactly_one_chain():
    with open(SAMPLE, encoding="utf-8-sig") as f:
        alerts = json.load(f)
    chains = baseline_a(alerts)
    ids = [i for c in chains for i in c]
    assert sorted(ids) == sorted(a["alert_id"] for a in alerts)
