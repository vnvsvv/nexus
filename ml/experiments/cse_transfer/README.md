# External transfer check for G2

[Run notebook](reproduce.ipynb) · [Original split](results/comparison.json) · [External results](results/cross-dataset.json) · [Sample provenance](results/sample-source.json)

Bashar Shwawrah, NEXUS, 16 December 2026. Report the run by its Git commit. This is a local Windows CPU experiment. The [Kaggle notebook](https://www.kaggle.com/code/basharshwawrah/notebook9ab5776cd3?scriptVersionId=376088687) covers the RF baseline only.

| Split | Model | False alarms / benign | Attacks found / attacks | FPR | Recall |
|---|---|---:|---:|---:|---:|
| UNSW test | RF | 1,626 / 344,284 | 14,257 / 14,258 | 0.4723% | 99.9930% |
| UNSW test | XGB | 1,618 / 344,284 | 14,253 / 14,258 | 0.4700% | 99.9649% |
| Independent CSE sample | RF | 87,925 / 88,048 | 9,050 / 11,952 | 99.8603% | 75.7195% |
| Independent CSE sample | XGB | 30,629 / 88,048 | 367 / 11,952 | 34.7867% | 3.0706% |

**Decision.** Keep ids-rf-001 for isolated lab measurement only. Both miss the 1% false-positive target on this external sample. No claim of N1 detection or lab accuracy follows from these data. Avoid automatic blocking. Collect independent gateway counters, alerts/hour and scenario results before choosing a model.

## Method

Use the released RF and fit 200 histogram XGBoost trees on the same 1,673,192 training flows. See [metadata](results/metadata.json) for the split hashes, model settings and feature weights. Stratification by binary label used seed 42 and 70/15/15 splits. Cap the four rates at training-only percentiles. A small stored cap difference between local and Kaggle preparation is identical after conversion to float32. Select the highest recall subject to validation FPR ≤1% independently for each algorithm. Freeze RF at 0.06000777864067201 and XGB at 0.14161725342273712. Apply each model unchanged to both test sets.

Scan all 18,893,708 CSE rows. Assign one seeded random priority per row, retain the smallest priorities within each binary class, and take 100,000 examples in population proportions. Recompute rates and use the same 24 nf-lite-1 features. No training, tuning or threshold changes use CSE labels. The original split may contain related flows. Median benign inbound packets fell from 19 to 2 across datasets. Capture conventions, duration and direction warrant investigation. These observations do not identify a single cause.

The December 19 reproduction uses one inference worker to stabilize score ordering. On CSE the original parallel RF run had ROC AUC 0.13560424357266124 and average precision 0.06778222049695118. The single-worker rerun changed both by less than 0.00000002. Every confusion matrix and per-family recall stayed identical. The JSON uses the single-worker results.

The two main metric files are reproducible below. Additional JSON files document the original run's distribution checks, validation comparison at common recall, and local timing snapshots. The latter used one thread, 50 warm-ups and 1,000 single-flow calls. They are machine-dependent and are not gateway measurements.

## Reproduce from the repository root

Use a fresh Python 3.11 environment. Inputs and outputs belong outside Git. Install the project, ML package and the isolated training dependencies.

```sh
python -m pip install -e . -e ./ml -r ml/experiments/cse_transfer/requirements.txt
python -m nexus_ml.data /data/NF-UNSW-NB15-v2.csv /data/nf-lite-cache-ids-rf-001
python ml/experiments/cse_transfer/reproduce.py /data /results/ids-xgb-001
```

Replace both paths as appropriate. Use a new output directory. For the notebook, set NEXUS_EXPERIMENT_INPUTS to /data and NEXUS_EXPERIMENT_OUTPUT to a new output path. The script compares all reported metrics with the committed JSON and stops on differences. Training time and model bytes may vary. Do not use optimized Python. CI independently checks the metric arithmetic with no downloads.

Inputs under /data

- [University of Queensland NetFlow v2](https://www.cyber.uq.edu.au/project/machine-learning-based-nids-datasets), NF-UNSW-NB15-v2.csv, SHA-256 `05019e3ac8d55b3f074f9f042623bbbb1af2527b8b78558c69353ccb2ccefa3f`. Cite Sarhan, Layeghy and Portmann, [Towards a Standard Feature Set for Network Intrusion Detection System Datasets](https://doi.org/10.1007/s11036-021-01843-0).
- [RF release](https://github.com/vnvsvv/nexus/releases/tag/ids-rf-001). Keep ids-rf-001-complete.zip and extract its contents into ids-rf-001/. Only a verified, trusted local bundle may be loaded. The script verifies the archive and compares all three inference files before loading.
- [NF-CSE-CIC-IDS2018-v2 CSV mirror](https://www.kaggle.com/datasets/bhuvanshbehal/nf-cse-cic-ids2018-v2). Save the original ZIP as NF-CSE-CIC-IDS2018-v2-kaggle.zip. Its pinned digest is in sample-source.json. The script expects the CSV at the archive root.

No dataset, serialized model, local credentials or dashboard changes are included.
