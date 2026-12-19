# StoryLine: Team Plan

**Course:** Security Analytics and Machine Learning (Ms Shafaq Rasheed)
**Deadline:** Saturday, 19 Dec 2026. Nothing is due after that. No presentation, no recording.
**Team:** Muhammad Abdullah (integration, MLOps), Muhammad Kamran Naveed (data + linker), Syed Azlan Shah (baselines, evaluation, Docker)

---

## 1. What we are actually building

The course grades **machine learning**, not security. So the priority order is:

1. A clean, honest **ML experiment**: data, features, models, metrics, comparison, error analysis.
2. A **reproducible pipeline**: git, tests, Docker, MLflow tracking.
3. **AWS deployment**: a bonus. If time runs out, we cut this first.

**The one-sentence project:** given a stream of alerts, (a) learn which pairs of alerts belong to the same attack, (b) group them into chains, (c) score each chain as malicious or benign, and (d) prove with numbers whether ML beats two simple non-ML baselines.

**What we hand in:** repo + results + a short written report (`docs/REPORT.md`) that follows the proposal's structure.

---

## 2. Ground rules (read these)

- **Git:** nobody pushes to `main`. Work on your own branch (`kamran/linker`, `azlan/baselines`, `abdullah/ci`), open a pull request, Abdullah merges. Commit small and often.
- **Never commit** AWS keys, `.env` files, Terraform state, or raw data dumps. A leaked key is the one unrecoverable mistake.
- **Stay in your own folder.** Editing someone else's folder without telling them causes merge conflicts.
- **Stuck for more than 45 minutes? Ask.** Do not sit on it for hours.
- **Everything in the repo must run from a fresh clone** with `pip install -r requirements.txt` (Docker comes later).
- **Fixed random seeds** everywhere (`seed=42`). Same input must give the same numbers.

---

## 3. Repo layout

```
storyline/
├── data/
│   ├── sample_alerts.json      # ~50 hand-written alerts (Kamran, FIRST task)
│   └── generated/              # output of the generator (gitignored if large)
├── src/storyline/
│   ├── ingest/generate.py      # synthetic data generator        (Kamran, Azlan: benign noise)
│   ├── features/pairs.py       # pair features                   (Kamran)
│   ├── models/linker.py        # logistic regression + XGBoost   (Kamran)
│   ├── models/chains.py        # alert pairs -> chains           (Abdullah)
│   ├── models/scorer.py        # chain malicious/benign scorer   (Abdullah)
│   ├── baselines/              # baseline A and B                (Azlan)
│   ├── eval/                   # metrics + comparison table      (Azlan)
│   └── api/                    # FastAPI wrapper                 (Abdullah)
├── tests/
├── docker/                     # Dockerfiles + compose           (Azlan)
├── infra/                      # Terraform                       (Abdullah, stretch goal)
├── .github/workflows/          # CI                              (Abdullah)
└── docs/                       # REPORT.md, datasheet            (everyone)
```

---

## 4. THE CONTRACT (frozen, do not change without telling everyone)

Every part of the project depends on these two things. If they change, the others' code breaks.

### 4.1 Alert schema

Every alert is a dict with exactly these 13 fields, in this order:

| Field | Meaning |
|---|---|
| `alert_id` | unique string |
| `timestamp` | ISO 8601 UTC |
| `source` | `wazuh`, `suricata` or `sysmon` |
| `host` | machine the alert is about (null for network alerts) |
| `dest_host` | target of a network alert (null otherwise) |
| `user` | username or null |
| `rule_id` | Wazuh-style rule ID |
| `rule_level` | severity 0-15 |
| `mitre_tactic` | `reconnaissance`, `execution`, `persistence`, `credential_access`, or `none` for benign |
| `description` | free text |
| `mitre_technique` | ATT&CK technique id from Wazuh `rule.mitre.id`, like `T1059.001`, or null if the rule has none |
| `rule_group` | one entry of Wazuh `rule.groups` (for example `sysmon`, `ids`, `authentication_failed`), or null |
| `run_id` | attack run ID like `run_07`, or `benign`. **This is the label. It must NEVER be used as a model feature.** |

`dest_host` exists because a network scan alert has no host of its own, only a target. The linker needs the feature "A's target equals B's host".

`mitre_technique` and `rule_group` belong to the rule, not to the event: one `rule_id` always has the same technique and group. They are placed before `run_id` so the label stays the last field.

### 4.2 Function signatures

```python
# features/pairs.py                (Kamran)
def pair_features(a: dict, b: dict) -> dict            # numeric features for one alert pair

# models/linker.py                 (Kamran)
def train_linker(alerts: list[dict], kind: str = "logreg") -> object   # kind: "logreg" | "xgboost"
def link_probability(model, a: dict, b: dict) -> float                 # 0.0 to 1.0

# models/chains.py                 (Abdullah)
def build_chains(alerts, model, threshold=0.5, max_size=50) -> list[list[str]]

# models/scorer.py                 (Abdullah)
def train_scorer(chains: list[list[str]], alerts: list[dict]) -> object
def score_chain(model, chain: list[str], alerts: list[dict]) -> float  # P(malicious)

# baselines/                       (Azlan)
def baseline_a(alerts, window_min=30) -> list[list[str]]
def baseline_b(alerts) -> list[list[str]]

# eval/                            (Azlan)
def evaluate(chains: list[list[str]], alerts: list[dict]) -> dict
```

**Every grouping method, baseline or ML, returns the same type:** a list of chains, each chain a list of `alert_id`s. This lets one evaluation function compare all three approaches with no special cases.

---

## 5. Correctness rules the ML must follow (this is where marks are won or lost)

These come from reviewing the original proposal. Examiners look for exactly these.

1. **Split by attack run, never by alert pair.** If pairs from the same run end up in both train and test, the model memorizes the run and the results are fake. Use:
   - Train: runs 1-14
   - Validation: runs 15-18
   - Test (held-out): runs 19-24, using **different techniques, hosts and timing** than training
   - Tune on validation. Touch the test set once, at the end.
2. **Accuracy is a trap.** Most alerts and chains are benign, so "always say benign" scores ~99%. Report precision, recall, F1 and a precision-recall curve.
3. **One definition of recall, stated in the report.** Recall = fraction of true attack alerts that appear in a chain flagged as malicious (pick top-K or a score threshold, write down which). Do not switch definitions after seeing results.
4. **Alert reduction** = (alerts in − chains out) / alerts in. Always report it **together with** recall. Reduction alone is meaningless.
5. **Benign data must not be too clean.** Include deliberately confusing benign activity (an admin running PowerShell, a legit scheduled task that creates a registry Run key, a vulnerability scan from IT). Otherwise the model looks unrealistically good.
6. **Imbalance:** attack alerts are a tiny fraction. Use class weights or resampling **on the training set only**, and say so.
7. **Report chain-merging errors:** how many chains wrongly merge two separate incidents. This is the known failure of connected-components grouping.
8. **Be honest about the limitation:** the data is synthetic and written by us. The report must say results show feasibility in a controlled environment, not real-world detection.

### Worked-example fix (use this in the report)

The proposal's trace for pair A-B (scan → PowerShell) set `same_host = 1`, but a scan alert only has a *destination*, so `same_host` should be **0**. Corrected trace with the stated weights (baseline -3.0, same host +2.0, same user +1.5, stage forward +1.0, -0.05 per minute):

- Pair A-B, 7 min gap: total = -3.0 + 0 + 0 + 1.0 - 0.35 = **-2.35**, p = 1/(1+e^2.35) ≈ **0.09** (not linked)
- Add feature "A's target equals B's host" at +1.5: total = **-0.85**, p ≈ **0.30** (**still not linked**)
- Needs weight ≈ +2.5 to cross 0.5 (total ≈ 0.15, p ≈ 0.54)

This is a good error-analysis story: one clue was missing, the fix helped but was not enough, and here is why. The report should show the *learned* weights from our actual model, not these illustrative ones.

---

## 6. Task sheets

### 6.1 Kamran: data and linker (critical path: be fast, everyone waits on you)

**Within 3 hours of starting (unblocks everyone):**
- [ ] Commit `data/sample_alerts.json` with ~50 hand-written alerts in the schema, including the proposal's A-B-C-D example (scan → PowerShell → Run key, plus an unrelated backup job).

**Then:**
- [ ] `ingest/generate.py`: synthetic generator, `--seed 42`, outputs JSON in the schema.
  - ~24 attack runs, each 30-80 alerts, stages: reconnaissance → execution → persistence → credential_access, with variation (skipped stages, different hosts/users, different timing).
  - Parameter `--pause-min N` that inserts a pause between attack steps. **Required** for the evasion experiment (set to 20).
  - Azlan adds benign noise (see 6.2). Agree on the function interface early.
- [ ] `features/pairs.py`: for each pair of alerts within a time window, compute: same host, same user, A.dest_host == B.host, time gap (min), stage moves forward, same source, rule-level difference. Keep the feature list in `docs/features.md`.
- [ ] `models/linker.py`: logistic regression first (print the learned weights), then XGBoost. Linker label = both alerts have the same non-benign `run_id`.
- [ ] Linker metrics on validation and test (pair-level precision/recall/F1, PR curve).

**Done means:** `python -m storyline.models.linker` trains both models and prints metrics for the standard and held-out splits.

### 6.2 Azlan: baselines, evaluation, Docker (works fully independently of Kamran using the sample file)

**Start with Part 1, using `data/sample_alerts.json` as soon as Kamran commits it (until then, write your own 10-alert test list in the schema).**

**Part 1: Baselines and evaluation (Wed-Thu)**
- [ ] `baselines/`: `baseline_a`: group alerts on the same host within a 30-minute window. `baseline_b`: 3-5 hand-written chained rules (e.g. scan then PowerShell on the same host within N minutes, PowerShell then Run key, Run key then credential access).
- [ ] `eval/`: `evaluate(chains, alerts)` returns a dict with: alert reduction ratio, recall of attack alerts, precision, F1, number of chains, number of wrongly merged chains (chains containing alerts from 2+ different `run_id`s). Add a function that prints the **comparison table**: Baseline A vs Baseline B vs ML.
- [ ] Unit tests in `tests/` with a tiny hand-checkable example (e.g. 4 alerts, expected numbers computed on paper). **Kamran and Abdullah must review this code. If the evaluation is wrong, every result is wrong.**
- [ ] Benign-noise generator function in `ingest/benign.py`: normal logins, backups, updates, plus the confusing cases listed in section 5, point 5.

**Part 2: Docker (Thu-Fri)**
- [ ] `docker/Dockerfile.train` and `docker/Dockerfile.api`: pinned dependency versions, non-root user, small base image (`python:3.11-slim`).
- [ ] `docker-compose.yml` that runs the training job and an MLflow server locally.
- [ ] **Done means:** `docker compose up` works on a clean machine and produces the comparison table.

**Part 3 (Fri-Sat):** write the dataset datasheet in `docs/datasheet.md` (how the data was generated, class counts, known limits) and help write the report.

### 6.3 Abdullah: chains, scorer, MLOps, integration

- [ ] Repo setup, collaborators, PR template, `.gitignore`, requirements.txt (Wed)
- [ ] `models/chains.py`: connect alert pairs whose probability exceeds the threshold (connected components), with a minimum average link strength and a chain size cap. Tests with the A-B-C-D example (A, B, C should form one chain, D alone).
- [ ] `models/scorer.py`: chain-level features (number of distinct tactics, credential-access present, crosses hosts, max rule level, duration, speed of progression). Random forest and XGBoost. Report precision, recall, F1, PR curve. Optional: Isolation Forest as a supporting signal.
- [ ] MLflow logging: every training run records data version, parameters, metrics, model file.
- [ ] CI with GitHub Actions: ruff, pytest, Bandit, gitleaks. Add Trivy once Docker images exist.
- [ ] FastAPI: `POST /chains` takes alerts, returns chains with scores.
- [ ] Drift check: Population Stability Index on 1-2 features (script is enough).
- [ ] Evasion experiment: rerun with `--pause-min 20`, report how Baseline A, Baseline B and the ML approach degrade.
- [ ] **Stretch (only if everything else is done):** Terraform (VPC, S3, ECR, EC2), billing alarm first, deploy the container. Described in the report as implemented or as future work, whichever is true.
- [ ] Integration: final comparison table and results for the report.

---

## 7. Schedule (deadline Saturday)

| Day | Kamran | Azlan | Abdullah |
|---|---|---|---|
| **Wed 16 Dec** | `sample_alerts.json` (first 3 hrs), generator started, pair features | Baseline A, evaluation harness + tests | repo, contract stubs, CI skeleton, chains.py |
| **Thu 17 Dec** | full dataset, linker v1 (logistic regression) | Baseline B, benign noise, Dockerfiles | scorer, MLflow hook, API skeleton |
| **Fri 18 Dec** | XGBoost linker, error analysis | docker compose, datasheet | CI complete, integration, evasion run |
| **Sat 19 Dec** | final held-out numbers, report: data + linker sections | report: baselines + evaluation sections | report: scorer, MLOps, limits; final check |

### Hard checkpoint: Friday night

Everything is merged to `main`, and **one command produces the comparison table** (Baseline A vs Baseline B vs ML, on the standard split and the held-out split). If this does not exist Friday night, Saturday turns into a fire drill.

### Cut order if time runs out (cut from the top)

1. AWS / Terraform deployment
2. Isolation Forest
3. Drift check
4. API
5. XGBoost for the scorer

**Never cut:** the by-run split, both baselines, the evaluation harness, error analysis, the honest limitations section. These are the project.

---

## 8. Report outline (`docs/REPORT.md`)

Reuse the proposal's text wherever it still holds. The report must show real numbers, not plans.

1. Introduction and problem statement
2. Data: generation, labeling, size, class balance, split by run (with a datasheet link)
3. Why ML? Baselines A and B
4. Method: features, linker (logistic regression, XGBoost), chain building, scorer
5. Results: comparison table, standard vs held-out split, PR curves, learned feature weights
6. Error analysis: pick 3-4 real failure cases and trace the numbers (the corrected A-B example is a template)
7. Evasion experiment (20-minute pauses) and what degraded
8. MLOps: git, CI, Docker, MLflow (and AWS if done)
9. Limitations: synthetic data, our own generator, small scale, feasibility not production readiness

If ML does not beat the baselines, **say so and explain why**. The proposal already commits to this, and it is a valid result.

---

## 9. Open question to answer in the report

The data is synthetic and generated by the same people who built the models. How do we know the model detects attack structure and not just our generator's habits? At minimum, the held-out runs must use different techniques, hosts and timing, and the report must state the gap between standard and held-out results openly.
