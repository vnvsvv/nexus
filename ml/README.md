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
