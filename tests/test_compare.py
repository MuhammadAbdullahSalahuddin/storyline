import json

import pytest

from storyline.eval.compare import compare, comparison_table, main


def mk(i, hhmm):
    return {
        "alert_id": i,
        "timestamp": f"2026-03-10T{hhmm}:00Z",
        "source": "wazuh",
        "host": "H",
        "dest_host": None,
        "user": None,
        "rule_id": "0",
        "rule_level": 3,
        "mitre_tactic": "none",
        "description": "",
        "mitre_technique": None,
        "rule_group": None,
        "run_id": "run_01",
    }


ALERTS = [mk("a1", "10:00"), mk("a2", "10:05")]


def test_compare_values():
    res = compare(ALERTS)
    a, b = res["Baseline A"], res["Baseline B"]
    assert a["num_chains"] == 1
    assert a["alert_reduction"] == pytest.approx(0.5)
    assert (a["precision"], a["recall"], a["f1"]) == (1.0, 1.0, 1.0)
    assert a["wrongly_merged"] == 0
    assert b["num_chains"] == 2
    assert b["alert_reduction"] == 0.0
    assert (b["precision"], b["recall"], b["f1"]) == (0.0, 0.0, 0.0)
    assert "ML" not in res


def test_ml_column_is_added_when_given():
    ml = compare(ALERTS)["Baseline A"]
    assert "ML" in compare(ALERTS, ml=ml)


def test_table_has_header_and_rows():
    table = comparison_table(compare(ALERTS))
    lines = table.splitlines()
    assert lines[0].startswith("Method")
    assert lines[2].startswith("Baseline A")
    assert lines[3].startswith("Baseline B")
    assert "0.500" in lines[2]


def test_main_prints_table(tmp_path, capsys):
    path = tmp_path / "alerts.json"
    path.write_text(json.dumps(ALERTS), encoding="utf-8")
    main(["--data", str(path)])
    out = capsys.readouterr().out
    assert "Baseline A" in out and "Baseline B" in out


def test_main_by_split(tmp_path, capsys, monkeypatch):
    monkeypatch.setattr(
        "storyline.models.linker.split_alerts",
        lambda alerts: {"train": alerts, "test": alerts[:1]},
    )
    path = tmp_path / "alerts.json"
    path.write_text(json.dumps(ALERTS), encoding="utf-8")
    main(["--data", str(path), "--by-split"])
    out = capsys.readouterr().out
    assert "[train]" in out and "[held-out]" in out
