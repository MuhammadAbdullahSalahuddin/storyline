"""Evaluation harness. Every grouping method returns list[list[alert_id]]."""


def evaluate(chains, alerts, flagged=None, min_flag_size=2):
    """Score a grouping against ground truth (run_id).

    Definitions (fixed, do not change after seeing results):
    - Alerts not in any chain count as singleton chains.
    - A chain is FLAGGED if flagged[i] is True. If `flagged` is None
      (baselines, which have no scores), a chain is flagged when it
      has >= min_flag_size alerts.
    - Attack alert = run_id != "benign".
    - recall    = attack alerts in flagged chains / all attack alerts
    - precision = attack alerts in flagged chains / all alerts in flagged chains
    - reduction = (alerts_in - chains_out) / alerts_in
    - wrongly_merged = chains containing alerts from 2+ different run_ids
    """
    by_id = {a["alert_id"]: a for a in alerts}
    covered = {i for c in chains for i in c}
    all_chains = [list(c) for c in chains] + [[i] for i in by_id if i not in covered]

    n_in = len(alerts)
    n_out = len(all_chains)
    reduction = (n_in - n_out) / n_in if n_in else 0.0

    if flagged is None:
        flags = [len(c) >= min_flag_size for c in all_chains]
    else:
        flags = list(flagged) + [False] * (len(all_chains) - len(flagged))

    attack_ids = {i for i, a in by_id.items() if a["run_id"] != "benign"}
    flagged_ids = {i for c, f in zip(all_chains, flags) if f for i in c}

    tp = len(flagged_ids & attack_ids)
    precision = tp / len(flagged_ids) if flagged_ids else 0.0
    recall = tp / len(attack_ids) if attack_ids else 0.0
    f1 = 2 * precision * recall / (precision + recall) if (precision + recall) else 0.0

    wrongly_merged = sum(
        1 for c in all_chains if len({by_id[i]["run_id"] for i in c}) >= 2
    )

    return {
        "alerts_in": n_in,
        "num_chains": n_out,
        "alert_reduction": reduction,
        "recall": recall,
        "precision": precision,
        "f1": f1,
        "wrongly_merged": wrongly_merged,
    }
