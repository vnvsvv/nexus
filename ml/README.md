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

Use Python 3.11 and install the offline reader in the lab virtual environment. Scapy is optional for the other commands. The PCAP test skips without it.

```sh
python -m pip install -e . -e "./ml[lab]"
python -m pytest -q ml/tests/test_lab.py
```

1. Coordinate one short, isolated IPv4 TCP curl from linux-vm-01 to the approved lab service at 192.168.20.10 port 8443. Capture on **nexus-gw** on the primary flow's Ethernet ingress interface (for example `ens34`, confirmed by Rakan). Start tcpdump before curl, stop after teardown and check for drops. Avoid `-i any` because the reader rejects Linux cooked frames. Record the UTC times before and after, interface, offload settings from `ethtool -k`, curl local port and run ID. Keep the PCAP private.
2. Match the primary routed FlowRecord to the L1 connection using the manifest, connection mapping, time window, addresses, ports and protocol. Confirm its capture_interface is the one you recorded. A VM-side trace or a different interface can serve as a diagnostic, but cannot establish this same-interface check. Repeat if the tuple was reused, the interface differs, packets were lost or the match is ambiguous.
3. In the lab, set IFACE to the confirmed interface. Use a fresh private directory. The following capture filter assumes the lab fixture addresses. Adjust both to the actual approved tuple if needed. The second command isolates the curl local port after capture.

```sh
tcpdump -i "$IFACE" -s 0 -w /private/l1.pcap 'ip and tcp and host 192.168.10.10 and host 192.168.20.10 and port 8443'
# After the request and teardown, stop capture and set LOCAL_PORT from curl.
tcpdump -r /private/l1.pcap -w /private/one.pcap "tcp and port $LOCAL_PORT"
python -m ml.lab pcap-row /private/one.pcap > /private/l1-row.json
python -m ml.lab parity /private/flow.json /private/l1-row.json
```

The reference reader uses Scapy directly, without NFStream, the API vector or gateway timestamps. It produces one UQ-style dataset_row with the directed tuple and FIRST_SEEN_UTC. It counts the IPv4 total length, directional packets and bytes, cumulative TCP flag masks, extrema and size bins. It floors packet times to milliseconds before subtracting first from last in each direction and overall. The training converter then derives the mean and four rates. Both readers see packets on the same host. Agreement tests packet counting and feature calculations. Separate evidence is needed to establish capture completeness or the original dataset exporter's conventions.

Use an untagged Ethernet capture of one complete exchange starting with SYN and SYN-ACK and ending with both FINs or a reset. The reader rejects fragments, repeated client SYNs, mixed tuples and timeout boundaries (15 s idle or 60 s active). Repeated SYNs can be retransmissions. Recapture an unambiguous short run instead of combining segments.

**Matching** requires the same directed five-tuple. The allowed start difference is ±1 ms for timestamp quantization on the same gateway. The signed start_delta_ms is reference minus gateway. A direction, tuple or start error has a distinct diagnostic. The allowance applies only to identifying the segment. All 24 pre-clipping features still follow the shared comparison policy, including exact durations. Exit 0 means agreement, 1 reports differences and 2 means invalid evidence or a failed request.

**Gateway access**. The saved flow.json above is the trusted JSON response of GET /api/v1/network/flows/{flow_id}. Use it if the service is unavailable during analysis. For a live read, use the gateway's existing NEXUS_DASHBOARD_TOKEN environment and choose the configured listener.

```sh
# G1 TLS listener, with the lab CA and a certificate valid for 192.168.10.1
python -m ml.lab parity --live --ca-file /private/lab-ca.pem "$FLOW_ID" /private/l1-row.json
# Only for a verified local HTTP listener on the gateway at 127.0.0.1:8000
python -m ml.lab parity --live "$FLOW_ID" /private/l1-row.json
```

There is no automatic fallback, proxy or redirect. Do not turn off certificate verification or put tokens in command arguments, reports or messages.

### Complete NOISE export on the gateway

For Omar's noise-only run, keep the original manifest. Once ingestion has settled, the gateway operator can export **every** linked and unlinked alert in the half-open UTC window and every incident for the manifest endpoint. The browser list and the alerts API stop at 500. This path does not use those lists.

Use the gateway Python environment with the repository packages and psycopg from server/requirements.txt. Run from the repository root with an existing PostgreSQL service profile for this lab database. The example name below is illustrative. Use a read-only account with visibility of all relevant rows and SELECT access to network_alerts (alert_id, created_utc) and incidents (endpoint_id, incident_id, detected_at_utc). Keep credentials in the operator's private PostgreSQL configuration.

```sh
export PGSERVICE=nexus_lab_reader
python -m ml.noise_export /private/NOISE.json /private/run-01
python -m ml.lab noise-run /private/NOISE.json /private/run-01/alerts.json /private/run-01/incidents.json
```

The destination must be new. In one repeatable-read, read-only snapshot the tool checks database totals against the distinct counts from noise-run. An undated row of unknown relevance or a count mismatch stops the export. Keep the manifest, the two minimal ID/time arrays and result.json together. Discard an incomplete run without result.json. A database snapshot proves only which rows were visible at export time. If late records arrive, repeat in a fresh directory. Document clock synchronization and continuous detection separately, and mark offline replay explicitly. A zero with missing coverage is unmeasured.

### Frozen baseline in the isolated lab

On the external CSE sample, ROC AUC was 0.136 for RF and 0.191 for XGBoost. Both values fall below 0.5, so check whether flow encoding and direction differ across datasets. The scores alone cannot establish the cause. Keep the thresholds frozen for lab evaluation.

```sh
python -m ml.lab noise-run /private/NOISE.json /private/alerts.json /private/incidents.json > /private/noise-result.json
python -m ml.lab scenario L1 /private/l1-flows.json > /private/l1-result.json
python -m ml.lab scenario N1 /private/n1-flows.json > /private/n1-result.json
```

Use the actual [noise.ps1](../lab/scenarios/noise.ps1) or [noise.sh](../lab/scenarios/noise.sh) manifest for NOISE.json. Plan 30 to 60 minutes. Both noise commands accept 1,800 through 3,615 seconds inclusive. The 15-second allowance covers an action finishing just after the hour. Keep the original manifest times. Events during the overrun count. Confirm continuous collection, synchronized clocks, ids-rf-001 and no competing runs. Both counts exclude the exact end of the window. Both hourly rates use the full measured duration.

- Supply a complete NetworkAlert array with alert_id and created_utc. Include linked and unlinked alerts. The gateway endpoint returns at most 500 entries. Verify coverage with the gateway owner or obtain a complete export. The original `noise START END alerts.json` command reports only gateway alerts.
- Supply a complete IncidentSummary array with endpoint_id, incident_id and detected_at_utc. The tool counts distinct incident IDs for the manifest endpoint and distinct gateway alert IDs across the lab. It reports separate totals and rates per hour. Compare with Omar's endpoint evaluation for the same manifest window and endpoint. An empty export means zero only with confirmed coverage.
- For each scenario use its manifest window, tuples and gateway mappings to export **all** associated FlowRecord segments, including benign predictions. Keep the selection query, input and manifest next to the result. The JSON includes eligible_flow_ids, excluded_flow_ids and flagged_flow_ids so the counts can be audited. The reader excludes duplicate_of and gateway-internal observations and rejects missing or inconsistent baseline predictions. Report the flagged fraction of eligible segments separately from incident recall.

The tool cannot establish export completeness or ground truth. Keep thresholds frozen and responses in dry-run mode. Mark missing evidence as unmeasured.
