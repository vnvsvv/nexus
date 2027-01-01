"""Offline consistency checks for the recorded comparison. CI needs no data download."""

import json
from pathlib import Path
import math
import pytest
from nexus_ml.features import FEATURE_ORDER

RESULTS = Path(__file__).parents[1] / "experiments" / "cse_transfer" / "results"


def load(name):
    return json.loads((RESULTS / f"{name}.json").read_text())


@pytest.mark.parametrize("model", ["rf", "xgb"])
def test_frozen_experiment_metrics(model):
    meta = load("metadata")
    assert meta["features"] == list(FEATURE_ORDER)
    assert meta["random_state"] == 42
    assert meta["target_fpr"] == 0.01
    sample = load("sample-source")
    assert (sample["size"], sample["attacks"]) == (100000, 11952)
    reports = load("comparison")
    assert reports["validation"][model]["test_fpr"] <= meta["target_fpr"]
    for split, result in [
        ("test", reports["test"][model]),
        ("validation", reports["validation"][model]),
        ("cse", load("cross-dataset")[model]),
    ]:
        (tn, fp), (fn, tp) = result["confusion_matrix"]
        assert all(type(x) is int and x >= 0 for x in (tn, fp, fn, tp))
        size, attacks = (
            (sample["size"], sample["attacks"])
            if split == "cse"
            else (meta["splits"][split]["rows"], meta["splits"][split]["attack"])
        )
        assert tn + fp + fn + tp == size
        assert fn + tp == attacks
        assert math.isclose(result["test_fpr"], fp / (tn + fp))
        assert math.isclose(result["recall"], tp / (fn + tp))
        assert math.isclose(result["precision"], tp / (tp + fp))
        assert math.isclose(result["f1"], 2 * tp / (2 * tp + fp + fn))
    assert reports["test"]["xgb"] == meta["metrics"]
    assert reports["test"]["rf"]["confusion_matrix"] == [[342658, 1626], [1, 14257]]
