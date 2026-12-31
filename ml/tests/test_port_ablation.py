"""Verify the offline report without fitting models or downloading data."""

import csv
import json
from pathlib import Path

from nexus_ml.features import FEATURE_ORDER

EXPERIMENTS = Path(__file__).parents[1] / "experiments"
HERE = EXPERIMENTS / "port_ablation"
BASE = EXPERIMENTS / "cse_transfer" / "results"


def test_port_ablation_metrics():
    run = json.loads((HERE / "ablation.json").read_text())
    assert run["removed"] == "l4_dst_port" in FEATURE_ORDER
    assert len(FEATURE_ORDER) == 24
    assert 0 <= run["threshold"] <= 1
    assert run["validation"]["fpr"] <= 0.01
    for name, benign, attack in (
        ("validation", 344283, 14258),
        ("test", 344284, 14258),
        ("CSE", 88048, 11952),
    ):
        result = run[name]
        assert result["tn"] + result["fp"] == benign
        assert result["tp"] + result["fn"] == attack
        assert result["fpr"] == result["fp"] / benign
        assert result["recall"] == result["tp"] / attack
        assert 0 <= result["auc"] <= 1


def test_comparison_matches_original_experiments():
    run = json.loads((HERE / "ablation.json").read_text())
    test = json.loads((BASE / "comparison.json").read_text())["test"]
    external = json.loads((BASE / "cross-dataset.json").read_text())
    with (HERE / "Comparison.csv").open(newline="") as stream:
        rows = list(csv.DictReader(stream))
    assert len(rows) == 6
    for sample, baseline, key in (("UNSW", test, "test"), ("CSE", external, "CSE")):
        for label, model in (("Random Forest", "rf"), ("XGBoost", "xgb"), ("RF without port", None)):
            row, = [r for r in rows if r["Sample"] == sample and r["Model"] == label]
            if model:
                record = baseline[model]
                (tn, fp), (fn, tp) = record["confusion_matrix"]
                auc = record["roc_auc"]
            else:
                record = run[key]
                tn, fp, fn, tp = (record[k] for k in ("tn", "fp", "fn", "tp"))
                auc = record["auc"]
            assert [int(row[k]) for k in ("TN", "FP", "FN", "TP")] == [tn, fp, fn, tp]
            assert row["False positive rate"] == f"{fp / (tn + fp):.4%}"
            assert row["Recall"] == f"{tp / (tp + fn):.4%}"
            assert row["ROC AUC"] == f"{auc:.5f}"
