import json
from pathlib import Path

from storyline.models.chains import _ts, build_chains

ALERTS = json.loads((Path(__file__).parents[1] / "data/sample_alerts.json").read_text())
BY_ID = {a["alert_id"]: a for a in ALERTS}


def stub_link(_m, a, b):
    gap = (_ts(b) - _ts(a)).total_seconds() / 60
    same = a["host"] and a["host"] == b["host"]
    tgt = a["dest_host"] and a["dest_host"] == b["host"]
    return 0.9 if (same or tgt) and gap <= 30 else 0.05


def chains():
    return build_chains(ALERTS, None, link_fn=stub_link)


def test_partition():
    flat = [x for c in chains() for x in c]
    assert sorted(flat) == sorted(BY_ID)  # each alert exactly once


def test_run01_together():
    c = next(c for c in chains() if "a007" in c)
    assert {"a007", "a009", "a010"} <= set(c)


def test_benign_ps_alone():
    assert ["a012"] in chains()


def test_it_scan_not_in_attack_chain():
    for c in chains():
        if {"a015", "a016", "a017", "a018"} & set(c):
            assert all(BY_ID[x]["run_id"] == "benign" for x in c)
