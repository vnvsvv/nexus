# NEXUS Random Forest baseline | ids-rf-001

The model detected 14,257 of 14,258 attack flows and flagged 1,626 of 344,284 benign flows on the held-out test split. The validation false-positive rate was 0.4604%, below the 1% target.

## Method

We used the University of Queensland NF-UNSW-NB15-v2 dataset (Sarhan, Layeghy, Portmann et al.). All 2,390,275 rows passed preparation. Each flow used 24 ordered nf-lite-1 features. We recomputed rates from counters and capped the four rates at their training-set 99.99th percentiles. The 200-tree random forest used balanced subsample weights, a minimum leaf size of two, and seed 42. Fitting took 162.34 seconds on Kaggle with scikit-learn 1.6.1.

| Stratified split | Benign | Attack | Total |
|---|---:|---:|---:|
| train | 1,606,655 | 66,537 | 1,673,192 |
| validation | 344,283 | 14,258 | 358,541 |
| test | 344,284 | 14,258 | 358,542 |

We chose the score threshold on validation to maximize recall within the false-positive budget. Scores at or above 0.06000777864067201 triggered an alert.

## Held-out results

| Actual class | Predicted benign | Predicted suspicious |
|---|---:|---:|
| Benign | 342,658 | 1,626 |
| Attack | 1 | 14,257 |

Precision was 89.76%, recall 99.993%, F1 0.9460, ROC AUC 0.99977, and average precision 0.99333 (the run's precision-recall summary). The test false-positive rate was 0.4723%. The one missed attack belonged to Fuzzers (99.9701% recall). Recall was 100% for Analysis, Backdoor, DoS, Exploits, Generic, Reconnaissance, Shellcode and Worms.

The largest impurity-based feature importances were shortest packet size (22.88%), server TCP flags (17.97%) and destination-to-source average throughput (7.99%). The companion JSON records every feature weight.

## Integration and limits

On Windows, Python 3.11.9 and scikit-learn 1.6.1 reproduced the Kaggle prediction for the first saved test row (benign, score 0.0). The split was random within one dataset. Related flows could occur across splits. Live gateway feature parity, alerts per hour, and inference latency still require lab measurement. Compare a known-initiator capture with Rakan's gateway export, including direction, packet-size bins, feature order and score.

[Saved Kaggle run](https://www.kaggle.com/code/basharshwawrah/notebook9ab5776cd3?scriptVersionId=376088687) · [Dataset source](https://staff.itee.uq.edu.au/marius/NIDS_datasets/)
