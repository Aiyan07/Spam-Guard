"""Service reading verified dataset reports, manifests, and model metadata."""
from __future__ import annotations

import json
from typing import Any, Dict

from backend.app.core.config import Settings


def read_json_safe(path, fallback: Dict[str, Any]) -> Dict[str, Any]:
    if not path.exists():
        return fallback
    return json.loads(path.read_text(encoding="utf-8"))


def get_model_info_payload(bundle, settings: Settings) -> Dict[str, Any]:
    comparison = read_json_safe(settings.model_comparison_path, {})
    return {
        "model_name": bundle.metadata.get("model_name", "SpamGuard SMS Threat Classifier"),
        "model_version": bundle.model_version,
        "selected_experiment": bundle.metadata.get("selected_experiment"),
        "algorithm": bundle.metadata.get("algorithm"),
        "calibration": bundle.metadata.get("calibration"),
        "vectorization": bundle.metadata.get("vectorization"),
        "hybrid_rule_weight": bundle.hybrid_rule_weight,
        "uncertainty_thresholds": bundle.metadata.get("uncertainty_thresholds", {}),
        "last_trained_utc": bundle.metadata.get("last_trained_utc"),
        "channel": bundle.metadata.get("channel", "sms"),
        "training_split": bundle.metadata.get("training_split", {}),
        "test_evaluation_ml_only": bundle.metadata.get("test_evaluation_ml_only", {}),
        "test_evaluation_hybrid": bundle.metadata.get("test_evaluation_hybrid", {}),
        "test_decided_excluding_uncertain": bundle.metadata.get("test_decided_excluding_uncertain", {}),
        "test_per_source_ml_only": bundle.metadata.get("test_per_source_ml_only", {}),
        "unseen_ncsu_phishing_positive_eval": bundle.metadata.get("unseen_ncsu_phishing_positive_eval", {}),
        "email_separate_experiment": bundle.metadata.get("email_separate_experiment", {}),
        "model_comparison_validation": comparison.get("experiments_on_validation", {}),
        "known_limitations": bundle.metadata.get("known_limitations", []),
        "not_llm_note": (
            "SpamGuard runs a deterministic statistical NLP pipeline (Word + Character TF-IDF with "
            "Logistic Regression and an explainable multi-signal rule layer) locally on CPU — "
            "it is not a generative LLM."
        ),
    }


def get_datasets_info_payload(settings: Settings) -> Dict[str, Any]:
    manifest = read_json_safe(settings.data_manifest_path, {"datasets": [], "splits": {}})
    quality = read_json_safe(settings.dataset_report_path, {})
    return {
        "manifest": manifest,
        "quality_report": quality,
    }
