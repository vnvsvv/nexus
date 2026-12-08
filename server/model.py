"""Load the flow classifier for the gateway (R6, step V1).

A model bundle is a directory with model.joblib, features.json and metadata.json, written by
Bashar's nexus_ml.train. model.joblib is a pickle: loading it runs code from the file. So the
gateway checks the file's SHA-256 against a pinned value BEFORE nexus_ml touches it, and refuses
to start on any mismatch. Deployment must also keep the bundle directory root-owned and read-only
to the nexus user; the hash check cannot stop a swap between hashing and loading.

Configuration (server/.env.example):
- NEXUS_MODEL_DIR unset: DummyClassifier (fixed "benign", model_version ids-dummy-000).
- NEXUS_MODEL_DIR set: NEXUS_MODEL_SHA256 is required, and any problem raises. There is no
  silent fallback to the dummy, so the flows process cannot run with a model nobody checked.
"""

from __future__ import annotations

import hashlib
import hmac
import logging
import os
import re
from pathlib import Path

from nexus_ml.classifier import DummyClassifier, FlowClassifier

log = logging.getLogger("nexus.model")

_SHA256 = re.compile(r"[0-9a-f]{64}")
_CHUNK = 1024 * 1024


class ModelBundleError(RuntimeError):
    """The configured model bundle is missing, unpinned or does not match its pinned hash."""


def file_sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        while chunk := handle.read(_CHUNK):
            digest.update(chunk)
    return digest.hexdigest()


def load_classifier(model_dir: Path, expected_sha256: str) -> FlowClassifier:
    """Verify model.joblib against expected_sha256, then load the bundle with nexus_ml.

    Raises ModelBundleError for a bad path or hash, and lets nexus_ml's ValueError through for
    a bundle whose feature order, feature_version, inputs or class labels do not match.
    """
    expected = expected_sha256.strip().lower()
    if not _SHA256.fullmatch(expected):
        raise ModelBundleError("NEXUS_MODEL_SHA256 must be 64 hexadecimal characters")
    model_dir = Path(model_dir)
    if not model_dir.is_dir():
        raise ModelBundleError(f"model directory not found: {model_dir}")
    model_file = model_dir / "model.joblib"
    if model_file.is_symlink():
        raise ModelBundleError(f"refusing a symlinked model file: {model_file}")
    if not model_file.is_file():
        raise ModelBundleError(f"model file not found: {model_file}")

    actual = file_sha256(model_file)
    if not hmac.compare_digest(actual, expected):
        log.error(
            "model hash mismatch, refusing to load",
            extra={
                "fields": {
                    "model_dir": str(model_dir),
                    "expected": expected,
                    "actual": actual,
                }
            },
        )
        raise ModelBundleError("model.joblib does not match NEXUS_MODEL_SHA256")

    classifier = FlowClassifier.load(model_dir)
    log.info(
        "model loaded",
        extra={
            "fields": {
                "model_version": classifier.model_version,
                "feature_version": "nf-lite-1",
                "threshold": classifier.threshold,
                "sha256": actual,
            }
        },
    )
    return classifier


def classifier_from_env() -> FlowClassifier | DummyClassifier:
    """Pick the classifier for the flows process from NEXUS_MODEL_DIR / NEXUS_MODEL_SHA256."""
    model_dir = os.environ.get("NEXUS_MODEL_DIR", "").strip()
    sha256 = os.environ.get("NEXUS_MODEL_SHA256", "").strip()
    if not model_dir:
        if sha256:
            raise ModelBundleError(
                "NEXUS_MODEL_SHA256 is set but NEXUS_MODEL_DIR is not"
            )
        log.warning(
            "NEXUS_MODEL_DIR not set, using DummyClassifier (every flow scores benign)"
        )
        return DummyClassifier()
    if not sha256:
        raise ModelBundleError("NEXUS_MODEL_DIR is set but NEXUS_MODEL_SHA256 is not")
    return load_classifier(Path(model_dir), sha256)
