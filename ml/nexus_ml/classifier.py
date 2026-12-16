"""Baseline predictor used by the gateway before a trained bundle is available."""

import json
import math
from pathlib import Path
from typing import Any

from nexus_contracts import FEATURE_VERSION, MLPrediction, NfLite1, utc_now_iso

from .features import FEATURE_ORDER, RATE_FIELDS, validated_vector


def _flow_vector(features: dict[str, Any] | NfLite1) -> list[float]:
    if isinstance(features, NfLite1):
        if features.ORDER != FEATURE_ORDER:
            raise ValueError("unexpected nf-lite-1 feature order")
        features = features.model_dump()
    if not isinstance(features, dict):
        raise ValueError("expected an nf-lite-1 feature dictionary or model")
    return validated_vector(features)


class DummyClassifier:
    """Return the fixed Week 1 baseline prediction for a flow."""

    model_version = "ids-dummy-000"

    def predict(self, features: dict[str, Any] | NfLite1) -> MLPrediction:
        _flow_vector(features)
        return MLPrediction(
            label="benign",
            score=0.0,
            threshold=0.5,
            model_version=self.model_version,
            predicted_at_utc=utc_now_iso(),
        )


class FlowClassifier:
    """Load a trusted, locally produced model bundle once for gateway inference."""

    def __init__(self, model, metadata):
        self.model = model
        self.threshold = float(metadata["threshold"])
        self.model_version = metadata["model_version"]
        self.caps = [(FEATURE_ORDER.index(name), float(metadata["rate_caps"][name]))
                     for name in RATE_FIELDS]
        if not 0 <= self.threshold <= 1 or not self.model_version:
            raise ValueError("invalid prediction metadata")
        if any(not math.isfinite(cap) or cap < 0 for _, cap in self.caps):
            raise ValueError("invalid rate caps")

    @classmethod
    def load(cls, bundle_dir: str | Path) -> "FlowClassifier":
        import joblib

        bundle = Path(bundle_dir)
        spec = json.loads((bundle / "features.json").read_text())
        metadata = json.loads((bundle / "metadata.json").read_text())
        if spec.get("features") != list(FEATURE_ORDER) or spec.get("feature_version") != FEATURE_VERSION:
            raise ValueError("incompatible feature specification")
        if metadata.get("feature_version") != FEATURE_VERSION:
            raise ValueError("incompatible model metadata")
        model = joblib.load(bundle / "model.joblib")
        if model.n_features_in_ != len(FEATURE_ORDER) or list(model.classes_) != [0, 1]:
            raise ValueError("incompatible model inputs or class labels")
        model.n_jobs = 1
        return cls(model, metadata)

    def predict(self, features: dict[str, Any] | NfLite1) -> MLPrediction:
        vector = _flow_vector(features)
        for index, cap in self.caps:
            vector[index] = min(vector[index], cap)
        score = float(self.model.predict_proba([vector])[0, 1])
        return MLPrediction(label="suspicious" if score >= self.threshold else "benign",
                            score=score, threshold=self.threshold, model_version=self.model_version,
                            predicted_at_utc=utc_now_iso())
