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

## Gateway model delivery

After review, the maintainer will attach the complete ids-rf-001 bundle to a
versioned NEXUS GitHub release. Download it from the repository Releases page
and extract model.joblib, features.json and metadata.json into one directory.
Install the repository contracts and the inference extra in the gateway venv:

    python -m pip install -e . -e "./ml[inference]"

From the extracted directory on the Linux gateway, verify the published model
digest before loading the trusted release:

    echo 'a4c532d2738cf394fd65e8b8967a77a9f4060f8b94fceb254c03eb4a0d68ef93  model.joblib' | sha256sum --check -

Proceed only on success. Use FlowClassifier.load with the extracted directory.
The reviewed digest is also in ml/reports/ids-rf-001.json. The saved training
metadata records scikit-learn 1.6.1. Joblib 1.6.0 is the verified Windows
reader version; the original run did not record its writer version.

## G2 lab measurements

Run from the repository root on Python 3.11 with the contracts and ML package installed. Test with `python -m pytest ml/tests/test_lab.py`. The API test uses a simulated reader and the shared flow fixture. These commands only measure existing evidence. Keep raw evidence on the lab machines. Record the commit, run ID, UTC interval, model digest, capture settings and export completeness with each result.

### One known L1 segment

Pick a primary routed flow from the matched L1 connection. Use the original source and destination direction, the same capture point and identical segment boundaries. On the gateway with the trusted API listening on loopback port 8000 and its existing script environment, run

```sh
python -m ml.lab parity --live "$FLOW_ID" /private/l1-row.json
```

This fetches one FlowRecord using the gateway's NEXUS_DASHBOARD_TOKEN. Do not copy the token to a client, shell arguments, or a report. For a saved response from GET /api/v1/network/flows/{flow_id}, use `python -m ml.lab parity /private/flow.json /private/l1-row.json`.

The second file is **one independent JSON object**. Use the dataset_row counter names from [the shared fixture](../contracts/fixtures/flow_feature_fixture.json), with numeric counters plus IPV4_SRC_ADDR and IPV4_DST_ADDR as strings, numeric L4_SRC_PORT and ISO FIRST_SEEN_UTC. Obtain counters from a separate export of the same captured segment. Do not copy the gateway feature vector into the reference. Check packet lengths, direction, flags, bins and timeout boundaries with the capture owner. If a reference is unavailable, leave parity unmeasured.

The tool compares all 24 features before rate clipping. It recomputes means and rates, reconstructs canonical order by name and uses the shared fixture policy. Exit 0 means agreement, 1 reports differences and 2 means invalid evidence or a failed request. A match checks one segment only.

### Frozen baseline in the isolated lab

```sh
python -m ml.lab noise 2026-12-19T10:00:00Z 2026-12-19T10:30:00Z /private/alerts.json
python -m ml.lab scenario L1 /private/l1-flows.json
python -m ml.lab scenario N1 /private/n1-flows.json
```

- Replace the example times with the actual 30–60 minute benign-only interval. Confirm ids-rf-001, continuous collection and no competing runs. Supply a complete JSON array of NetworkAlert objects (alert_id and created_utc required). Both linked and unlinked alerts count. Deduplicate IDs and count creation times in [start, end). The alerts endpoint returns at most 500 entries. Have the gateway owner verify full coverage or export the entire window. An empty array is valid only after confirming that no alerts occurred.
- For each scenario, use the run manifest and gateway mappings to export all associated FlowRecord segments, including benign predictions, as one JSON array. Avoid selecting by alert or prediction. The reader excludes duplicate_of and gateway-internal observations and rejects missing or inconsistent baseline predictions. Report flagged / eligible segments and exclusions. A segment fraction is not incident recall.
- The tool cannot establish export completeness or ground truth. Do not tune on these runs. Keep responses in dry-run mode. Report missing evidence as unmeasured.
