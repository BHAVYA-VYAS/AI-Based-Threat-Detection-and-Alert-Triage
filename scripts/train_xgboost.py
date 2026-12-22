"""Train Stage 1 XGBoost pre-filter on SecAlertBench.

Usage:
    backend/.venv/bin/python scripts/train_xgboost.py
"""

from __future__ import annotations

import json
import sys
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

import joblib
from sklearn.compose import ColumnTransformer
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.metrics import (
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
    roc_auc_score,
)
from sklearn.model_selection import train_test_split
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import OneHotEncoder
from xgboost import XGBClassifier

REPO_ROOT = Path(__file__).resolve().parent.parent
BACKEND_DIR = REPO_ROOT / "backend"
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from app.ml.features import (  # noqa: E402
    CATEGORICAL_COLUMNS,
    NUMERIC_COLUMNS,
    TEXT_COLUMNS,
    build_feature_dataframe,
)

DEFAULT_DATASET_PATH = (
    REPO_ROOT
    / "data"
    / "SecAlertBench"
    / "0x02. Processed SecAlertBench Dataset"
    / "secalertbench.json"
)
MODEL_OUTPUT_PATH = BACKEND_DIR / "app" / "ml" / "xgb_pipeline.joblib"
METRICS_OUTPUT_PATH = BACKEND_DIR / "app" / "ml" / "metrics.json"


def map_label(raw_label: object) -> int:
    """Map SecAlertBench Label ('Attack' / 'Non-Attack') to binary target."""
    normalized = str(raw_label).strip().lower()
    if normalized in ("attack", "true_positive", "1", "malicious"):
        return 1
    if normalized in ("non-attack", "non_attack", "false_positive", "0", "benign"):
        return 0
    raise ValueError(f"Unexpected Label value: {raw_label!r}")


def build_pipeline(scale_pos_weight: float) -> Pipeline:
    """Construct ColumnTransformer + XGBClassifier pipeline."""
    transformers = [
        (
            f"tfidf_{col}",
            TfidfVectorizer(max_features=250, ngram_range=(1, 2), sublinear_tf=True),
            col,
        )
        for col in TEXT_COLUMNS
    ]
    transformers.append(
        (
            "cat",
            OneHotEncoder(handle_unknown="ignore"),
            CATEGORICAL_COLUMNS,
        )
    )
    transformers.append(("num", "passthrough", NUMERIC_COLUMNS))

    preprocessor = ColumnTransformer(transformers=transformers, sparse_threshold=0.3)

    clf = XGBClassifier(
        n_estimators=250,
        max_depth=6,
        learning_rate=0.1,
        subsample=0.85,
        colsample_bytree=0.85,
        scale_pos_weight=scale_pos_weight,
        eval_metric="logloss",
        random_state=42,
        n_jobs=-1,
    )

    return Pipeline([("preprocessor", preprocessor), ("classifier", clf)])


def main() -> None:
    if not DEFAULT_DATASET_PATH.exists():
        raise FileNotFoundError(
            f"SecAlertBench dataset not found at {DEFAULT_DATASET_PATH}. "
            "See data/README.md to clone it locally."
        )

    with DEFAULT_DATASET_PATH.open("r", encoding="utf-8") as f:
        records = json.load(f)

    raw_counts = Counter(r.get("Label") for r in records)
    print(f"Loaded {len(records)} records from {DEFAULT_DATASET_PATH}")
    print(f"Raw Label distribution: {dict(raw_counts)}")

    y = [map_label(r.get("Label")) for r in records]
    binary_counts = Counter(y)
    print(
        f"Binary target distribution -> False Positive (0): {binary_counts[0]}, "
        f"True Positive (1): {binary_counts[1]}"
    )

    X = build_feature_dataframe(records)

    # Stratified 70 / 15 / 15 split
    X_train, X_temp, y_train, y_temp = train_test_split(
        X, y, test_size=0.30, stratify=y, random_state=42
    )
    X_val, X_test, y_val, y_test = train_test_split(
        X_temp, y_temp, test_size=0.50, stratify=y_temp, random_state=42
    )
    print(f"Split sizes -> train: {len(X_train)}, val: {len(X_val)}, test: {len(X_test)}")

    train_counts = Counter(y_train)
    scale_pos_weight = train_counts[0] / max(train_counts[1], 1)

    pipeline = build_pipeline(scale_pos_weight=scale_pos_weight)
    pipeline.fit(X_train, y_train)

    # Validation check
    val_preds = pipeline.predict(X_val)
    val_f1 = f1_score(y_val, val_preds)
    print(f"Validation F1: {val_f1:.4f}")

    # Test evaluation
    test_probs = pipeline.predict_proba(X_test)[:, 1]
    test_preds = (test_probs >= 0.5).astype(int)

    tn, fp, fn, tp = confusion_matrix(y_test, test_preds).ravel()
    fpr = fp / (fp + tn) if (fp + tn) > 0 else 0.0

    metrics = {
        "model": "XGBClassifier (Stage 1 Pre-filter)",
        "dataset": "SecAlertBench",
        "total_records": len(records),
        "split": {
            "train": len(X_train),
            "val": len(X_val),
            "test": len(X_test),
            "random_state": 42,
        },
        "class_distribution": {
            "false_positive_non_attack": binary_counts[0],
            "true_positive_attack": binary_counts[1],
        },
        "test_metrics": {
            "precision": round(float(precision_score(y_test, test_preds)), 4),
            "recall": round(float(recall_score(y_test, test_preds)), 4),
            "f1": round(float(f1_score(y_test, test_preds)), 4),
            "false_positive_rate": round(float(fpr), 4),
            "roc_auc": round(float(roc_auc_score(y_test, test_probs)), 4),
            "confusion_matrix": {
                "tn": int(tn),
                "fp": int(fp),
                "fn": int(fn),
                "tp": int(tp),
            },
        },
        "validation_f1": round(float(val_f1), 4),
        "trained_at": datetime.now(timezone.utc).isoformat(),
    }

    MODEL_OUTPUT_PATH.parent.mkdir(parents=True, exist_ok=True)
    joblib.dump(pipeline, MODEL_OUTPUT_PATH)
    with METRICS_OUTPUT_PATH.open("w", encoding="utf-8") as f:
        json.dump(metrics, f, indent=2)

    print("Test Metrics:", json.dumps(metrics["test_metrics"], indent=2))
    print(f"Saved model pipeline to {MODEL_OUTPUT_PATH}")
    print(f"Saved metrics to {METRICS_OUTPUT_PATH}")


if __name__ == "__main__":
    main()

