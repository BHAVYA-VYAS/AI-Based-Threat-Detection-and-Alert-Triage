"""Stage 1 XGBoost inference module for SecAlertBench alert triage."""

from __future__ import annotations

import json
from functools import lru_cache
from pathlib import Path
from typing import Any

import joblib

from app.ml.features import build_feature_dataframe

ML_DIR = Path(__file__).resolve().parent
MODEL_PATH = ML_DIR / "xgb_pipeline.joblib"
METRICS_PATH = ML_DIR / "metrics.json"
BENCHMARK_RESULTS_PATH = ML_DIR / "benchmark_results.json"


@lru_cache(maxsize=1)
def _load_pipeline() -> Any:
    """Load and cache the trained scikit-learn/XGBoost pipeline."""
    if not MODEL_PATH.exists():
        raise FileNotFoundError(
            f"Trained Stage 1 model not found at {MODEL_PATH}. "
            "Run scripts/train_xgboost.py first."
        )
    return joblib.load(MODEL_PATH)


def is_model_available() -> bool:
    """Return True if xgb_pipeline.joblib exists on disk."""
    return MODEL_PATH.exists()


def load_metrics() -> dict[str, Any] | None:
    """Load saved Stage 1 evaluation metrics from metrics.json if available."""
    if not METRICS_PATH.exists():
        return None
    with METRICS_PATH.open("r", encoding="utf-8") as f:
        return json.load(f)


def load_benchmark_results() -> dict[str, Any] | None:
    """Load saved 3-stage benchmark results from benchmark_results.json if available."""
    if not BENCHMARK_RESULTS_PATH.exists():
        return None
    with BENCHMARK_RESULTS_PATH.open("r", encoding="utf-8") as f:
        return json.load(f)


def predict_alert(payload: dict[str, Any]) -> dict[str, Any]:
    """Score a single raw alert payload using the Stage 1 XGBoost pipeline.

    Returns:
        {
            "stage1_score": float,  # Probability of Attack / True Positive [0.0, 1.0]
            "stage1_label": str,    # "true_positive" or "false_positive"
        }
    """
    pipeline = _load_pipeline()
    features_df = build_feature_dataframe([payload])
    prob_attack = float(pipeline.predict_proba(features_df)[0, 1])
    label = "true_positive" if prob_attack >= 0.5 else "false_positive"

    return {
        "stage1_score": round(prob_attack, 4),
        "stage1_label": label,
    }
