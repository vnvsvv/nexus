"""Train and evaluate the Week 2 random forest from prepared Parquet splits."""

import argparse
import json
from pathlib import Path
from tempfile import TemporaryDirectory
from time import perf_counter

import joblib
import numpy as np
import pandas as pd
import sklearn
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import (average_precision_score, confusion_matrix, f1_score, precision_score,
                             recall_score, roc_auc_score, roc_curve)

from nexus_contracts import FEATURE_VERSION
from .features import FEATURE_ORDER


def validation_threshold(y, scores, target_fpr):
    if not 0 <= target_fpr <= 1:
        raise ValueError("target FPR must be in [0, 1]")
    fpr, recall, thresholds = roc_curve(y, scores, drop_intermediate=False)
    eligible = np.flatnonzero((fpr <= target_fpr) & (thresholds <= 1))
    if not len(eligible):
        # A threshold of one can still reject every flow when the largest score is below one.
        if max(scores) < 1:
            return 1.0
        raise ValueError("No deployable threshold meets the validation FPR target")
    return float(thresholds[eligible[np.argmax(recall[eligible])]])


def train(cache: Path, out: Path, target_fpr: float = 0.01):
    if out.exists():
        raise FileExistsError(out)
    manifest = json.loads((cache / "preparation.json").read_text())
    if manifest["features"] != list(FEATURE_ORDER):
        raise ValueError("unexpected training feature order")
    model = RandomForestClassifier(n_estimators=200, min_samples_leaf=2, class_weight="balanced_subsample",
                                   n_jobs=-1, random_state=42)
    frame = pd.read_parquet(cache / "train.parquet")
    started = perf_counter()
    model.fit(frame[list(FEATURE_ORDER)].to_numpy(dtype="float32"), frame["Label"])
    training_seconds = perf_counter() - started
    del frame
    validation = pd.read_parquet(cache / "validation.parquet")
    scores = model.predict_proba(validation[list(FEATURE_ORDER)].to_numpy(dtype="float32"))[:, 1]
    threshold = validation_threshold(validation["Label"], scores, target_fpr)
    benign = validation["Label"] == 0
    validation_fpr = float(np.mean(scores[benign] >= threshold))
    del validation
    test = pd.read_parquet(cache / "test.parquet")
    scores = model.predict_proba(test[list(FEATURE_ORDER)].to_numpy(dtype="float32"))[:, 1]
    predicted = scores >= threshold
    y = test["Label"]
    tn, fp, fn, tp = confusion_matrix(y, predicted, labels=[0, 1]).ravel().tolist()
    metrics = {"precision": float(precision_score(y, predicted, zero_division=0)),
               "recall": float(recall_score(y, predicted)), "f1": float(f1_score(y, predicted)),
               "roc_auc": float(roc_auc_score(y, scores)), "average_precision": float(average_precision_score(y, scores)),
               "test_fpr": fp / (fp + tn), "confusion_matrix": [[tn, fp], [fn, tp]],
               "attack_family_recall": test.assign(detected=predicted).loc[y == 1].groupby("Attack")["detected"].mean().to_dict()}
    metadata = {**manifest, "model_version": out.name, "feature_version": FEATURE_VERSION, "threshold": threshold,
                "target_fpr": target_fpr, "validation_fpr": validation_fpr, "metrics": metrics,
                "joblib_version": joblib.__version__, "sklearn_version": sklearn.__version__, "training_seconds": training_seconds,
                "feature_importances": dict(zip(FEATURE_ORDER, model.feature_importances_.tolist(), strict=True))}
    out.parent.mkdir(parents=True, exist_ok=True)
    with TemporaryDirectory(dir=out.parent) as tmp:
        bundle = Path(tmp) / "bundle"
        bundle.mkdir()
        joblib.dump(model, bundle / "model.joblib", compress=3)
        (bundle / "features.json").write_text(json.dumps({"feature_version": FEATURE_VERSION,
                                                        "features": list(FEATURE_ORDER)}, indent=2))
        (bundle / "metadata.json").write_text(json.dumps(metadata, indent=2))
        (bundle / "CHANGELOG.md").write_text(f"# {out.name}\n\nInitial random forest baseline.\n")
        (bundle / "report.md").write_text(f"# {out.name}\n\nValidation FPR: {validation_fpr:.4%}\n\n"
                                          f"Test recall: {metrics['recall']:.4%}\n\nTest FPR: {metrics['test_fpr']:.4%}\n")
        bundle.rename(out)
    return metadata


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--cache", type=Path, required=True)
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--target-fpr", type=float, default=0.01)
    args = parser.parse_args()
    print(json.dumps(train(args.cache, args.out, args.target_fpr), indent=2))

