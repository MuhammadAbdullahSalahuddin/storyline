## Chain scorer (Section 4)
Chains are built by joining alert pairs whose linker probability exceeds the linker's validation-chosen
threshold (union-find, size cap 50, drop components with mean link strength < 0.6). A random forest
(300 trees, class_weight="balanced", seed 42) then scores each chain from 11 features: alert count,
distinct tactics, credential access / persistence present, crosses hosts, distinct users, max/mean
rule level, duration, alerts per minute, and fraction of forward stage steps. A chain is labelled
malicious if it contains at least one attack alert; the label is never a feature. Class imbalance is
handled by class weights on the training set only. The scorer's flag threshold is chosen on
validation F1 (grid 0.05-0.95); the held-out test set is scored with that fixed threshold.

## Results summary (Section 5)
Held-out test (runs 19-24), validation-chosen thresholds:
| Method | Recall | Precision | F1 | Merged |
| Baseline A | 0.997 | 0.076 | 0.141 | 35 |
| Baseline B | 0.000 | 0.000 | 0.000 | 0 |
| ML logreg | 0.500 | 0.887 | 0.639 | 16 |
| ML xgboost | 0.468 | 0.752 | 0.577 | 21 |
Baseline A reaches high recall only by flagging nearly everything (precision 0.08). Baseline B
fails on held-out because its rules name the standard rule IDs and the held-out runs use others
(rule_id PSI 0.354 between train and test). ML gives the best F1 and the best precision.
Operating-point note: our first test evaluation used a fixed scorer threshold of 0.5 (logreg recall
0.965, precision 0.419; xgboost 0.945 / 0.418). We then switched to a validation-tuned threshold,
which trades recall for precision. This change was made after seeing test results at 0.5, so the
test set was looked at more than once; both operating points are reported for that reason.
Where the loss comes from (logreg, test): 22 benign alerts sit in flagged chains - 9 are decoys
absorbed into attack chains and 13 are in 6 purely benign chains the scorer wrongly flagged.

## Evasion experiment (Section 7)
Attack steps paused 20-25 minutes (--pause-min 20). Models trained on normal timing, evaluated on
paused data (held-out test): Baseline A recall 0.930 / precision 0.087; Baseline B recall 0.000;
ML logreg recall 0.003 / F1 0.006; ML xgboost recall 0.009 / F1 0.017. The linker learned that
close-in-time alerts belong together, so slow attacks never form chains. When trained on paused
data (a different experiment, mitigation), xgboost recovers to recall 0.919 / precision 0.883 /
F1 0.900 on held-out; logreg reaches only recall 0.427 / F1 0.531. Conclusion: the ML approach is
fragile to timing evasion unless retrained on it.

## MLOps and drift (Section 8)
Git with branch-per-person and PR-only merges to main (branch protection); CI on every PR runs
ruff, pytest, bandit and gitleaks; Docker images for training and for the API (non-root,
pinned dependencies); MLflow (sqlite backend) logs parameters, metrics, a data hash and the model
for each run; FastAPI exposes POST /chains returning scored chains. A PSI drift check
(eval/drift.py) compares label-free features between data sets. Train vs test: rule_id mix PSI 0.354
(major shift), alert-gap PSI ~0. Normal vs paused: all-alert gap PSI 0.001, serious-alert gap PSI
0.118 (moderate). The check warned weakly about an evasion that cut recall to near zero, so
aggregate PSI is not sufficient to detect targeted evasion. AWS/Terraform deployment was not
implemented and is future work.

## Limitations (Section 9)
- Data is synthetic and written by us; results show feasibility in a controlled setting, not
  real-world detection.
- Held-out runs differ in rule IDs, hosts, users and timing, but come from the same generator;
  we cannot fully rule out that models learn generator habits.
- Single seed (42); no variance across seeds is reported.
- The scorer is trained on chains built from the same training alerts the linker saw, so training
  chains are cleaner than real ones.
- Test data was evaluated more than once (see operating-point note).
- Decoy benign alerts on attack hosts/users are absorbed into attack chains, capping precision.
