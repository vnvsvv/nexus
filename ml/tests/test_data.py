import json
from pathlib import Path

import pytest

pd = pytest.importorskip("pandas")
pytest.importorskip("pyarrow")
pytest.importorskip("sklearn")

from nexus_ml.data import prepare_dataset
from nexus_ml.features import FEATURE_ORDER, from_dataset_row


def test_stratified_cache_matches_contract_and_drops_invalid_rows(tmp_path):
    fixture = Path(__file__).resolve().parents[2] / "contracts/fixtures/flow_feature_fixture.json"
    row = json.loads(fixture.read_text())["dataset_row"]
    csv = tmp_path / "flows.csv"
    rows = [dict(row, Label=i % 2, Attack="Generic" if i % 2 else "Benign") for i in range(100)]
    rows.append(dict(rows[0], IN_PKTS="inf"))
    pd.DataFrame(rows).to_csv(csv, index=False)
    output = tmp_path / "cache"
    report = prepare_dataset(csv, output, chunk_size=17)
    assert report["rows_dropped"] == 1
    assert [v["rows"] for v in report["splits"].values()] == [70, 15, 15]
    for name in report["splits"]:
        split = pd.read_parquet(output / f"{name}.parquet")
        assert list(split.columns) == [*FEATURE_ORDER, "Label", "Attack"]
        assert split.iloc[0][list(FEATURE_ORDER)].tolist() == from_dataset_row(row)
        assert abs(split["Label"].sum() - len(split) / 2) <= 1
    with pytest.raises(FileExistsError):
        prepare_dataset(csv, output)


def test_baseline_bundle_round_trip(tmp_path):
    from nexus_ml import FlowClassifier
    from nexus_ml.train import train

    fixture = Path(__file__).resolve().parents[2] / "contracts/fixtures/flow_feature_fixture.json"
    row = json.loads(fixture.read_text())["dataset_row"]
    rows = [dict(row, IN_BYTES=(20 if i % 2 else 1500), Label=i % 2,
                 Attack="Generic" if i % 2 else "Benign") for i in range(100)]
    csv = tmp_path / "flows.csv"
    pd.DataFrame(rows).to_csv(csv, index=False)
    cache, bundle = tmp_path / "cache", tmp_path / "ids-test"
    prepare_dataset(csv, cache)
    report = train(cache, bundle)
    assert report["validation_fpr"] <= 0.01
    assert report["metrics"]["confusion_matrix"][1][0] == 0
    features = dict(zip(FEATURE_ORDER, from_dataset_row(rows[1]), strict=True))
    from nexus_contracts import MLPrediction

    prediction = FlowClassifier.load(bundle).predict(features)
    assert isinstance(prediction, MLPrediction)
    assert prediction.label == "suspicious"
    assert prediction.threshold == report["threshold"]
    assert prediction.model_version == bundle.name
    spec = bundle / "features.json"
    spec.write_text(json.dumps({"feature_version": "nf-lite-1", "features": list(reversed(FEATURE_ORDER))}))
    with pytest.raises(ValueError, match="incompatible feature"):
        FlowClassifier.load(bundle)
    spec.write_text(json.dumps({"feature_version": "unsupported", "features": list(FEATURE_ORDER)}))
    with pytest.raises(ValueError, match="incompatible feature"):
        FlowClassifier.load(bundle)
