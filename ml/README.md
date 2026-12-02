# NEXUS ML

Install from the repository root in a Python 3.11+ virtual environment.

```sh
python -m pip install -e ".[tools]" -e ./ml
```

## Run

Use `from_dataset_row(row)` for UQ NetFlow v2 data and `from_nflow(flow)`
for an NFStream flow with the packet-size plugin described in the shared
[feature contract](../contracts/flow-features.md). Both use the documented rate
formulas. Set `recompute_rates=False` on the dataset converter only to inspect
the original dataset rates.

## Test with fixtures

```sh
python -m pytest -q ml
python tools/validate_fixtures.py
```

Both conversion paths match the fixture under the nf-lite-1 policy. Run python tools/validate_fixtures.py --require-ml to require both paths. Integer features and feature ordering use exact comparison. Mean packet size and four rates use the shared floating-point tolerance.

## Run against the mock server

The converters run locally with the fixture. They do not depend on the mock API.

## Run in the lab

Use the gateway's NFStream fields and packet-size counters. Dataset direction,
nProbe rate semantics, and parity on live gateway exports still need empirical
verification before training or integration.

## Prepare the Week 2 training splits

Install the optional dependencies in the Python 3.11 environment with
`python -m pip install -e "./ml[training]"` from the repository root. Run
`python -m nexus_ml.data NF-UNSW-NB15-v2.csv PATH_TO_NEW_CACHE`.
The output contains train, validation and test Parquet files and preparation.json.
The manifest records split counts, discarded rows and training-only rate caps.
Use only the ordered 24 features as model inputs. Label is the target and Attack
is retained for evaluation by attack family. Apply the saved rate caps at inference.

## Train on Kaggle

In a private CPU notebook, attach the official NF-UNSW-NB15-v2 CSV and this
checkout. Install the contracts and the ML training extra in the notebook runtime.
Use the input CSV path that Kaggle shows for the attached dataset.

    python -m nexus_ml.data INPUT_CSV /kaggle/working/nf-lite-cache
    python -m nexus_ml.train --cache /kaggle/working/nf-lite-cache --out /kaggle/working/ids-rf-001 --target-fpr 0.01

The validation set selects the decision threshold and the held-out test set supplies
the final metrics. Load a trusted bundle with `nexus_ml.FlowClassifier.load(path)`.
