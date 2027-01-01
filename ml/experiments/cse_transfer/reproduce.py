"""Reproduce ids-xgb-001 and score both frozen classifiers on the external CSE sample."""

import argparse
import hashlib
import json
import platform
import time
import zipfile
from collections import Counter
from pathlib import Path

import joblib
import numpy as np
import pandas as pd
import pyarrow as pa
import pyarrow.csv as csv
import sklearn
import xgboost
from nexus_ml.classifier import FlowClassifier
from nexus_ml.data import DATASET_COUNTER_COLUMNS, prepare
from nexus_ml.train import FEATURE_ORDER, validation_threshold
from sklearn.metrics import average_precision_score, confusion_matrix, roc_auc_score

cols = list(FEATURE_ORDER)


def read(p):
    return json.loads(p.read_text())


def save(p, data):
    p.write_text(json.dumps(data, indent=2, allow_nan=False), encoding="utf8")


def sha(p):
    with p.open("rb") as file:
        return hashlib.file_digest(file, "sha256").hexdigest()


def verify_rf(root, rf):
    archive = root / "ids-rf-001-complete.zip"
    if (
        sha(archive)
        != "380d5b271db746710abcc558069d1274c22b4690a82f044486e130a18b859d71"
    ):
        raise ValueError("Unexpected RF release SHA-256")
    with zipfile.ZipFile(archive) as z:
        for name in ["model.joblib", "features.json", "metadata.json"]:
            if z.read(name) != (rf / name).read_bytes():
                raise ValueError("RF release mismatch: " + name)


def metrics(frame, scores, threshold):
    y = frame.Label.to_numpy()
    pred = scores >= threshold
    tn, fp, fn, tp = confusion_matrix(y, pred, labels=[0, 1]).ravel().tolist()
    return dict(
        precision=tp / max(1, tp + fp),
        recall=tp / (tp + fn),
        f1=2 * tp / (2 * tp + fp + fn),
        test_fpr=fp / (fp + tn),
        accuracy=(tp + tn) / len(y),
        confusion_matrix=[[tn, fp], [fn, tp]],
        roc_auc=float(roc_auc_score(y, scores)),
        average_precision=float(average_precision_score(y, scores)),
        attack_family_recall=frame.assign(detected=pred)
        .loc[y == 1]
        .groupby("Attack")
        .detected.mean()
        .to_dict(),
    )


def split(cache, manifest, name):
    frame = pd.read_parquet(cache / (name + ".parquet"))
    assert list(frame.columns) == cols + ["Label", "Attack"]
    assert (
        len(frame) == manifest["splits"][name]["rows"]
        and int(frame.Label.sum()) == manifest["splits"][name]["attack"]
    )
    x = frame[cols].to_numpy("float32")
    assert np.isfinite(x).all()
    return frame, x


def run(root, out):
    if not __debug__:
        raise RuntimeError("Run with Python assertions enabled")
    if out.exists():
        raise FileExistsError(out)
    cache = root / "nf-lite-cache-ids-rf-001"
    rf = root / "ids-rf-001"
    verify_rf(root, rf)
    path = root / "NF-CSE-CIC-IDS2018-v2-kaggle.zip"
    if sha(path) != "09398d66ac13d40916ebcf1e3bb46ebc39bed8b81594758c08ac0b4f80c50fe7":
        raise ValueError("Unexpected CSE archive digest")
    manifest = read(cache / "preparation.json")
    baseline = read(rf / "metadata.json")
    for k in ["features", "splits", "random_state"]:
        assert manifest[k] == baseline[k]
    assert manifest["rate_caps"].keys() == baseline["rate_caps"].keys()
    for k, v in manifest["rate_caps"].items():
        assert np.float32(v) == np.float32(baseline["rate_caps"][k])
    assert cols == manifest["features"]
    train, x = split(cache, manifest, "train")
    cfg = dict(
        n_estimators=200,
        max_depth=6,
        learning_rate=0.1,
        objective="binary:logistic",
        tree_method="hist",
        n_jobs=4,
        random_state=42,
        eval_metric="logloss",
        scale_pos_weight=manifest["splits"]["train"]["benign"]
        / manifest["splits"]["train"]["attack"],
    )
    print("Fitting", x.shape, cfg, flush=True)
    model = xgboost.XGBClassifier(**cfg)
    start = time.perf_counter()
    model.fit(x, train.Label.to_numpy())
    elapsed = time.perf_counter() - start
    print("Fit seconds", elapsed, flush=True)
    del train, x
    val, x = split(cache, manifest, "validation")
    scores = model.predict_proba(x)[:, 1].astype("float64")
    threshold = validation_threshold(val.Label, scores, 0.01)
    validation = metrics(val, scores, threshold)
    assert validation["test_fpr"] <= 0.01
    forest = joblib.load(rf / "model.joblib")
    forest.n_jobs = 1
    report = {
        "validation": {
            "rf": metrics(val, forest.predict_proba(x)[:, 1], baseline["threshold"]),
            "xgb": validation,
        }
    }
    del val, x
    test, x = split(cache, manifest, "test")
    scores = model.predict_proba(x)[:, 1].astype("float64")
    results = metrics(test, scores, threshold)
    reference = metrics(test, forest.predict_proba(x)[:, 1], baseline["threshold"])
    assert reference["confusion_matrix"] == baseline["metrics"]["confusion_matrix"]
    report["test"] = {"rf": reference, "xgb": results}
    print("RF and XGB test", reference, results, flush=True)
    meta = {
        **manifest,
        "model_version": "ids-xgb-001",
        "feature_version": "nf-lite-1",
        "threshold": threshold,
        "target_fpr": 0.01,
        "validation_fpr": validation["test_fpr"],
        "metrics": results,
        "training_seconds": elapsed,
        "hyperparameters": cfg,
        "xgboost_version": xgboost.__version__,
        "sklearn_version": sklearn.__version__,
        "numpy_version": np.__version__,
        "python_version": platform.python_version(),
        "joblib_version": joblib.__version__,
        "feature_importances": dict(zip(cols, model.feature_importances_.tolist())),
        "split_sha256": {p.name: sha(p) for p in cache.glob("*.parquet")},
    }
    out.mkdir(parents=True)
    joblib.dump(model, out / "model.joblib", compress=3)
    model.save_model(out / "model.ubj")
    save(out / "metadata.json", meta)
    save(out / "features.json", read(rf / "features.json"))
    save(out / "comparison.json", report)
    sample = out / "cse-sample.parquet"
    n = 100000

    def sample_cse(path, sample, n, out):
        keys = [*DATASET_COUNTER_COLUMNS, "Attack", "Label"]
        rng = np.random.default_rng(42)
        total = Counter()
        pools = {}
        with zipfile.ZipFile(path) as z, z.open("NF-CSE-CIC-IDS2018-v2.csv") as f:
            stream = csv.open_csv(
                f,
                read_options=csv.ReadOptions(block_size=16 * 1024 * 1024),
                convert_options=csv.ConvertOptions(
                    include_columns=keys, column_types={k: pa.string() for k in keys}
                ),
            )
            # Keep the n smallest random priorities per class across all batches.
            for j, record in enumerate(stream):
                batch = pa.Table.from_batches([record])
                labels = record.column("Label").cast(pa.int8()).to_numpy()
                assert np.isin(labels, [0, 1]).all()
                rank = rng.random(len(labels))
                for value in (0, 1):
                    indices = np.flatnonzero(labels == value)
                    total[value] += len(indices)
                    if not len(indices):
                        continue
                    if value in pools:
                        old = pools[value]
                        indices = indices[rank[indices] < old["rank"].to_numpy().max()]
                        if not len(indices):
                            continue
                    new = batch.take(pa.array(indices)).append_column(
                        "rank", pa.array(rank[indices])
                    )
                    pool = (
                        pa.concat_tables([pools[value], new]) if value in pools else new
                    )
                    if len(pool) > n:
                        best = np.argpartition(pool["rank"].to_numpy(), n - 1)[:n]
                        pool = pool.take(pa.array(best))
                    pools[value] = pool
                if j % 30 == 0:
                    print("Scanned", sum(total.values()), flush=True)
        attacks = round(n * total[1] / sum(total.values()))
        rows = []
        for label, count in [(0, n - attacks), (1, attacks)]:
            p = pools[label].sort_by("rank").slice(0, count)
            rows.append(p.drop(["rank"]).to_pandas())
        print("Population", total, "sample", attacks, flush=True)
        data = prepare(pd.concat(rows, ignore_index=True))
        assert len(data) == n, len(data)
        data.to_parquet(sample, index=False)
        save(
            out / "sample-source.json",
            dict(
                source="https://www.kaggle.com/datasets/bhuvanshbehal/nf-cse-cic-ids2018-v2",
                archive_sha256=sha(path),
                population=dict(total),
                size=n,
                attacks=attacks,
                seed=42,
                scheme="uniform priority sample stratified by binary Label; proportional allocation",
            ),
        )

    sample_cse(path, sample, n, out)
    data = pd.read_parquet(sample)
    assert (data.Attack.str.strip().str.lower().eq("benign") == (data.Label == 0)).all()
    result = {}
    for name, bundle in [("rf", rf), ("xgb", out)]:
        clf = FlowClassifier.load(bundle)
        meta = read(bundle / "metadata.json")
        x = data[cols].copy()
        for field, cap in meta["rate_caps"].items():
            x[field] = x[field].clip(upper=cap)
        clf.model.set_params(n_jobs=1)
        scores = clf.model.predict_proba(x.to_numpy("float32"))[:, 1].astype("float64")
        result[name] = metrics(data, scores, clf.threshold)
        print(name, result[name], flush=True)
    save(out / "cross-dataset.json", result)

    expected = Path(__file__).parent / "results"
    for filename in ["comparison.json", "cross-dataset.json"]:
        actual = read(out / filename)
        if actual != read(expected / filename):
            raise ValueError(
                f"{filename} differs from the recorded metrics. Inspect the output before citing it."
            )
    print("Reproduced both reported metric files exactly.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("inputs", type=Path)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    run(args.inputs, args.output)
