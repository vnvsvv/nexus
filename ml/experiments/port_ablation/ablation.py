"""Run the offline destination-port experiment on prepared NetFlow splits."""

import argparse
import hashlib
import json
from pathlib import Path

import numpy as np
import pandas as pd
import sklearn
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import confusion_matrix, roc_auc_score

from nexus_ml.features import FEATURE_ORDER
from nexus_ml.train import validation_threshold


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("cache", type=Path)
    parser.add_argument("sample", type=Path)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    if args.output.exists():
        raise FileExistsError(args.output)
    meta = json.loads((args.cache / "preparation.json").read_text())
    removed = "l4_dst_port"
    columns = [key for key in FEATURE_ORDER if key != removed]
    if list(FEATURE_ORDER) != meta["features"] or len(columns) != 23:
        raise ValueError("Expected the original nf-lite-1 cache")
    hashes: dict[str, str] = {}
    results = {"sklearn": sklearn.__version__, "removed": removed, "sha256": hashes}

    def read(name: str) -> tuple[np.ndarray, pd.Series]:
        path = args.sample if name == "CSE" else args.cache / f"{name}.parquet"
        with path.open("rb") as stream:
            hashes[name] = hashlib.file_digest(stream, "sha256").hexdigest()
        data = pd.read_parquet(path)
        counts = (
            {"rows": 100000, "attack": 11952}
            if name == "CSE"
            else meta["splits"][name]
        )
        if (
            len(data) != counts["rows"]
            or not data.Label.isin([0, 1]).all()
            or data.Label.sum() != counts["attack"]
        ):
            raise ValueError(f"Unexpected labels or sample size in {name}")
        if name == "CSE":
            for field, cap in meta["rate_caps"].items():
                data[field] = data[field].clip(upper=cap)
        x = data[columns].to_numpy("float32")
        if not np.isfinite(x).all():
            raise ValueError(f"Non-finite input in {name}")
        return x, data.Label

    model = RandomForestClassifier(
        n_estimators=200,
        min_samples_leaf=2,
        class_weight="balanced_subsample",
        n_jobs=4,
        random_state=42,
    )
    model.fit(*read("train"))
    for name in ("validation", "test", "CSE"):
        x, y = read(name)
        scores = model.predict_proba(x)[:, 1]
        if name == "validation":
            threshold = validation_threshold(y, scores, 0.01)
            results["threshold"] = threshold
        matrix = confusion_matrix(y, scores >= threshold, labels=[0, 1])
        tn, fp, fn, tp = matrix.ravel().tolist()
        results[name] = {
            "tn": tn,
            "fp": fp,
            "fn": fn,
            "tp": tp,
            "fpr": fp / (fp + tn),
            "recall": tp / (tp + fn),
            "auc": float(roc_auc_score(y, scores)),
        }
    with args.output.open("x", encoding="utf-8") as output:
        json.dump(results, output, indent=2, allow_nan=False)


if __name__ == "__main__":
    main()
