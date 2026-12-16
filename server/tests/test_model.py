"""Tests for server/model.py: hash-pinned model bundle loading (R6 V1).

Each test builds a tiny throwaway bundle in tmp_path in the layout nexus_ml.train writes
(model.joblib, features.json, metadata.json). No network, no database, no real model.
"""

from __future__ import annotations

import json
import random
import statistics
import time
from pathlib import Path

import joblib
import pytest
from nexus_ml.classifier import DummyClassifier, FlowClassifier
from nexus_ml.features import FEATURE_ORDER, RATE_FIELDS
from sklearn.ensemble import RandomForestClassifier

from nexus_contracts import (
    FEATURE_VERSION,
    MLPrediction,
    NfLite1,
    validate_against_schema,
)
from server import model as model_mod
from server.model import (
    ModelBundleError,
    classifier_from_env,
    file_sha256,
    load_classifier,
)

FIXTURE = (
    Path(__file__).resolve().parents[2]
    / "contracts"
    / "fixtures"
    / "flow_feature_fixture.json"
)
RATE_CAP = 5000.0


def fixture_flow() -> NfLite1:
    data = json.loads(FIXTURE.read_text(encoding="utf-8"))
    return NfLite1(
        **dict(zip(data["expected_names"], data["expected_vector"], strict=True))
    )


def make_bundle(
    root: Path, *, features=None, feature_version=FEATURE_VERSION
) -> tuple[Path, str]:
    """Write a 3-tree forest bundle; return (bundle_dir, sha256 of model.joblib)."""
    rng = random.Random(0)
    rows = [[rng.uniform(0, 2000) for _ in FEATURE_ORDER] for _ in range(40)]
    labels = [i % 2 for i in range(40)]
    forest = RandomForestClassifier(n_estimators=3, random_state=0).fit(rows, labels)
    bundle = root / "ids-test-001"
    bundle.mkdir()
    joblib.dump(forest, bundle / "model.joblib")
    (bundle / "features.json").write_text(
        json.dumps(
            {
                "feature_version": feature_version,
                "features": list(features or FEATURE_ORDER),
            }
        )
    )
    (bundle / "metadata.json").write_text(
        json.dumps(
            {
                "model_version": bundle.name,
                "feature_version": FEATURE_VERSION,
                "threshold": 0.5,
                "rate_caps": dict.fromkeys(RATE_FIELDS, RATE_CAP),
            }
        )
    )
    return bundle, file_sha256(bundle / "model.joblib")


def test_valid_bundle_scores_fixture_as_schema_valid_prediction(tmp_path):
    bundle, sha = make_bundle(tmp_path)
    classifier = load_classifier(bundle, sha.upper())  # case-insensitive pin
    prediction = classifier.predict(fixture_flow())
    assert isinstance(prediction, MLPrediction)
    assert (
        validate_against_schema(
            "ml_prediction", prediction.model_dump(mode="json", exclude_none=True)
        )
        == []
    )
    assert prediction.model_version == "ids-test-001"
    assert prediction.label == ("suspicious" if prediction.score >= 0.5 else "benign")


def test_wrong_hash_refuses_before_unpickling(tmp_path, monkeypatch):
    bundle, sha = make_bundle(tmp_path)

    def must_not_unpickle(*args, **kwargs):
        raise AssertionError("joblib.load called despite a hash mismatch")

    monkeypatch.setattr(joblib, "load", must_not_unpickle)
    wrong = ("0" if sha[0] != "0" else "1") + sha[1:]
    with pytest.raises(ModelBundleError, match="does not match"):
        load_classifier(bundle, wrong)


def test_tampered_model_file_is_refused(tmp_path):
    bundle, sha = make_bundle(tmp_path)
    with (bundle / "model.joblib").open("ab") as handle:
        handle.write(b"\0")
    with pytest.raises(ModelBundleError, match="does not match"):
        load_classifier(bundle, sha)


@pytest.mark.parametrize("pin", ["", "abc", "g" * 64, "a" * 63])
def test_malformed_pin_is_refused(tmp_path, pin):
    bundle, _ = make_bundle(tmp_path)
    with pytest.raises(ModelBundleError, match="64 hexadecimal"):
        load_classifier(bundle, pin)


def test_swapped_feature_order_is_refused(tmp_path):
    order = list(FEATURE_ORDER)
    order[0], order[1] = order[1], order[0]
    bundle, sha = make_bundle(tmp_path, features=order)
    with pytest.raises(ValueError, match="incompatible feature"):
        load_classifier(bundle, sha)


def test_other_feature_version_is_refused(tmp_path):
    bundle, sha = make_bundle(tmp_path, feature_version="nf-lite-2")
    with pytest.raises(ValueError, match="incompatible feature"):
        load_classifier(bundle, sha)


def test_missing_model_file_and_dir_are_refused(tmp_path):
    bundle, sha = make_bundle(tmp_path)
    (bundle / "model.joblib").unlink()
    with pytest.raises(ModelBundleError, match="model file not found"):
        load_classifier(bundle, sha)
    with pytest.raises(ModelBundleError, match="model directory not found"):
        load_classifier(tmp_path / "nope", sha)


def test_symlinked_model_file_is_refused(tmp_path):
    bundle, sha = make_bundle(tmp_path)
    real = tmp_path / "elsewhere.joblib"
    (bundle / "model.joblib").rename(real)
    (bundle / "model.joblib").symlink_to(real)
    with pytest.raises(ModelBundleError, match="symlinked"):
        load_classifier(bundle, sha)


def test_rates_above_the_training_cap_are_clipped(tmp_path, monkeypatch):
    bundle, sha = make_bundle(tmp_path)
    classifier = load_classifier(bundle, sha)
    seen: list[list[float]] = []
    real_proba = classifier.model.predict_proba

    def spy(rows):
        seen.append(list(rows[0]))
        return real_proba(rows)

    monkeypatch.setattr(classifier.model, "predict_proba", spy)
    flow = fixture_flow()
    huge = classifier.predict(flow.model_copy(update={"src_to_dst_second_bytes": 1e12}))
    at_cap = classifier.predict(
        flow.model_copy(update={"src_to_dst_second_bytes": RATE_CAP})
    )
    index = FEATURE_ORDER.index("src_to_dst_second_bytes")
    assert seen[0][index] == seen[1][index] == RATE_CAP
    assert huge.score == at_cap.score


def test_env_without_model_dir_uses_dummy(monkeypatch):
    monkeypatch.delenv("NEXUS_MODEL_DIR", raising=False)
    monkeypatch.delenv("NEXUS_MODEL_SHA256", raising=False)
    assert isinstance(classifier_from_env(), DummyClassifier)


def test_env_with_model_dir_never_falls_back_to_dummy(tmp_path, monkeypatch):
    bundle, sha = make_bundle(tmp_path)
    monkeypatch.setenv("NEXUS_MODEL_DIR", str(bundle))
    monkeypatch.delenv("NEXUS_MODEL_SHA256", raising=False)
    with pytest.raises(ModelBundleError, match="NEXUS_MODEL_SHA256 is not"):
        classifier_from_env()
    monkeypatch.setenv("NEXUS_MODEL_SHA256", "0" * 64)
    with pytest.raises(ModelBundleError, match="does not match"):
        classifier_from_env()
    monkeypatch.setenv("NEXUS_MODEL_SHA256", sha)
    assert isinstance(classifier_from_env(), FlowClassifier)


def test_pin_without_model_dir_is_refused(monkeypatch):
    monkeypatch.delenv("NEXUS_MODEL_DIR", raising=False)
    monkeypatch.setenv("NEXUS_MODEL_SHA256", "0" * 64)
    with pytest.raises(ModelBundleError, match="NEXUS_MODEL_DIR is not"):
        classifier_from_env()


def test_prediction_latency_is_reported(tmp_path, capsys):
    """Informational only: the 3-tree model says nothing about the 200-tree ids-rf-001."""
    bundle, sha = make_bundle(tmp_path)
    classifier = load_classifier(bundle, sha)
    flow = fixture_flow()
    timings = []
    for _ in range(1000):
        start = time.perf_counter()
        classifier.predict(flow)
        timings.append((time.perf_counter() - start) * 1000)
    timings.sort()
    with capsys.disabled():
        print(
            f"\n[{model_mod.__name__}] tiny-model predict ms: "
            f"p50={statistics.median(timings):.3f} p99={timings[989]:.3f}"
        )
