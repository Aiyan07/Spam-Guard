"""Model artifact and metadata loader with compatibility verification."""
from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, Optional

import joblib


@dataclass
class ModelBundle:
    pipeline: Any
    metadata: Dict[str, Any]
    model_version: str
    low_threshold: float
    high_threshold: float
    hybrid_rule_weight: float


_cached_bundle: Optional[ModelBundle] = None


def load_model_bundle(model_path: Path, metadata_path: Path, force_reload: bool = False) -> ModelBundle:
    global _cached_bundle
    if _cached_bundle is not None and not force_reload:
        return _cached_bundle

    if not model_path.exists():
        raise FileNotFoundError(f"Model pipeline artifact missing at {model_path}")
    if not metadata_path.exists():
        raise FileNotFoundError(f"Model metadata missing at {metadata_path}")

    pipeline = joblib.load(model_path)
    if not hasattr(pipeline, "predict_proba"):
        raise RuntimeError("Loaded model pipeline does not expose calibrated predict_proba().")

    # Smoke sanity verification on a deterministic pair of strings
    probe = pipeline.predict_proba(["hello friend", "URGENT claim free prize"])
    if probe.shape != (2, 2):
        raise RuntimeError(f"Unexpected model output shape during startup check: {probe.shape}")

    metadata = json.loads(metadata_path.read_text(encoding="utf-8"))
    thresholds = metadata.get("uncertainty_thresholds") or {}
    low_t = float(thresholds.get("low_threshold", 0.35))
    high_t = float(thresholds.get("high_threshold", 0.65))
    w_rule = float(metadata.get("hybrid_rule_weight", 0.15))

    _cached_bundle = ModelBundle(
        pipeline=pipeline,
        metadata=metadata,
        model_version=str(metadata.get("model_version", "spamguard-sms-v3.0.0")),
        low_threshold=low_t,
        high_threshold=high_t,
        hybrid_rule_weight=w_rule,
    )
    return _cached_bundle
