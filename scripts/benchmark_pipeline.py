"""End-to-end 3-stage benchmark evaluation on a stratified held-out SecAlertBench sample.

Uses the exact same random_state=42 stratified 70/15/15 split as
`scripts/train_xgboost.py` to guarantee zero data leakage.

Usage:
    backend/.venv/bin/python scripts/benchmark_pipeline.py --limit 30
"""

from __future__ import annotations

import argparse
import json
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from sklearn.metrics import accuracy_score, confusion_matrix, f1_score, precision_score, recall_score
from sklearn.model_selection import train_test_split

REPO_ROOT = Path(__file__).resolve().parent.parent
BACKEND_DIR = REPO_ROOT / "backend"
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from app.llm.analyst import GEMINI_MODEL, analyze_alert  # noqa: E402
from app.main import _record_to_alert_input  # noqa: E402
from app.ml.classifier import predict_alert  # noqa: E402
from app.verifier.evidence_verifier import verify_and_gate  # noqa: E402

DEFAULT_DATASET_PATH = (
    REPO_ROOT
    / "data"
    / "SecAlertBench"
    / "0x02. Processed SecAlertBench Dataset"
    / "secalertbench.json"
)
BENCHMARK_OUTPUT_PATH = BACKEND_DIR / "app" / "ml" / "benchmark_results.json"


def map_label(raw_label: object) -> int:
    """Map SecAlertBench Label ('Attack' / 'Non-Attack') to binary target."""
    normalized = str(raw_label).strip().lower()
    if normalized in ("attack", "true_positive", "1", "malicious"):
        return 1
    if normalized in ("non-attack", "non_attack", "false_positive", "0", "benign"):
        return 0
    raise ValueError(f"Unexpected Label value: {raw_label!r}")


def _is_transient_gemini_error(fallback_reason: str | None) -> bool:
    if not fallback_reason:
        return False
    upper = fallback_reason.upper()
    return any(code in upper for code in ("429", "503", "RESOURCE_EXHAUSTED", "UNAVAILABLE"))


def _analyze_with_backoff(alert: Any, stage1_score: float) -> Any:
    """Call Stage 2 analyze_alert with 2 exponential backoff retries (3s, 6s) on 429/503."""
    delays = (3.0, 6.0)
    result = analyze_alert(alert, stage1_score)
    for delay in delays:
        if not (result.used_fallback and _is_transient_gemini_error(result.fallback_reason)):
            break
        print(f"  [Retry] Transient Gemini error, retrying in {delay:.0f}s...")
        time.sleep(delay)
        result = analyze_alert(alert, stage1_score)
    return result


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Benchmark 3-stage SecAlertBench triage pipeline.")
    parser.add_argument("--dataset", type=Path, default=DEFAULT_DATASET_PATH)
    parser.add_argument("--limit", type=int, default=30, help="Stratified test sample size.")
    parser.add_argument("--delay", type=float, default=1.0, help="Seconds to wait between alerts.")
    return parser.parse_args()


def main() -> None:
    args = parse_args()
    if not args.dataset.exists():
        raise FileNotFoundError(f"Dataset not found at {args.dataset}")

    with args.dataset.open("r", encoding="utf-8") as f:
        records = json.load(f)

    y_all = [map_label(r.get("Label")) for r in records]
    indices = list(range(len(records)))

    # Exact same 70 / 15 / 15 split as scripts/train_xgboost.py
    _, idx_temp, _, y_temp = train_test_split(
        indices, y_all, test_size=0.30, stratify=y_all, random_state=42
    )
    _, idx_test, _, y_test = train_test_split(
        idx_temp, y_temp, test_size=0.50, stratify=y_temp, random_state=42
    )

    if args.limit < len(idx_test):
        sample_idx, _, sample_y, _ = train_test_split(
            idx_test, y_test, train_size=args.limit, stratify=y_test, random_state=42
        )
    else:
        sample_idx, sample_y = idx_test, y_test

    print(f"Running 3-stage benchmark on {len(sample_idx)} stratified held-out test alerts...")

    s1_preds: list[int] = []
    auto_y_true: list[int] = []
    auto_y_pred: list[int] = []
    latencies_ms: list[float] = []

    total_citations = 0
    verified_citations = 0
    alerts_with_hallucination = 0
    abstention_count = 0
    abstention_breakdown = {
        "hallucination": 0,
        "low_confidence": 0,
        "stage_disagreement": 0,
    }
    fallback_count = 0

    for i, (rec_idx, y_true) in enumerate(zip(sample_idx, sample_y), start=1):
        alert = _record_to_alert_input(rec_idx, records[rec_idx])
        t0 = time.perf_counter()

        stage1 = predict_alert(alert.raw_payload)
        s1_score = float(stage1["stage1_score"])
        s1_pred = 1 if s1_score >= 0.5 else 0
        s1_preds.append(s1_pred)

        stage2 = _analyze_with_backoff(alert, s1_score)
        if stage2.used_fallback:
            fallback_count += 1

        stage3 = verify_and_gate(
            raw_payload=alert.raw_payload,
            citations=stage2.cited_evidence,
            llm_verdict=stage2.verdict,
            llm_confidence=stage2.confidence,
            stage1_score=s1_score,
        )
        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        latencies_ms.append(elapsed_ms)

        total_citations += len(stage3.annotated_citations)
        verified_citations += stage3.verified_count
        if not stage3.verification_passed:
            alerts_with_hallucination += 1

        if stage3.final_verdict == "human_escalation":
            abstention_count += 1
            reason_text = (stage3.abstention_reason or "").lower()
            if "hallucinated" in reason_text:
                abstention_breakdown["hallucination"] += 1
            if "confidence" in reason_text or "requested human review" in reason_text:
                abstention_breakdown["low_confidence"] += 1
            if "disagreement" in reason_text:
                abstention_breakdown["stage_disagreement"] += 1
        else:
            auto_y_true.append(y_true)
            auto_y_pred.append(1 if stage3.final_verdict == "true_positive" else 0)

        print(
            f"[{i}/{len(sample_idx)}] {alert.alert_id} | y={y_true} | "
            f"s1={s1_score:.3f} | final={stage3.final_verdict} | {elapsed_ms:.0f}ms"
        )

        if i < len(sample_idx) and args.delay > 0:
            time.sleep(args.delay)

    tn, fp, fn, tp = confusion_matrix(sample_y, s1_preds, labels=[0, 1]).ravel()
    s1_fpr = fp / (fp + tn) if (fp + tn) > 0 else 0.0

    n = len(sample_idx)
    auto_count = len(auto_y_true)
    selective_acc = float(accuracy_score(auto_y_true, auto_y_pred)) if auto_count > 0 else 0.0
    selective_f1 = float(f1_score(auto_y_true, auto_y_pred, zero_division=0)) if auto_count > 0 else 0.0
    citation_verif_rate = (verified_citations / total_citations) if total_citations > 0 else 1.0
    hallucination_rate = (alerts_with_hallucination / n) if n > 0 else 0.0

    results = {
        "sample_size": n,
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "model_used": GEMINI_MODEL if fallback_count < n else f"{GEMINI_MODEL} (fallback)",
        "fallback_count": fallback_count,
        "stage1_only": {
            "precision": round(float(precision_score(sample_y, s1_preds, zero_division=0)), 4),
            "recall": round(float(recall_score(sample_y, s1_preds, zero_division=0)), 4),
            "f1": round(float(f1_score(sample_y, s1_preds, zero_division=0)), 4),
            "fpr": round(float(s1_fpr), 4),
        },
        "full_3_stage": {
            "auto_triaged_count": auto_count,
            "abstention_rate": round(abstention_count / n, 4) if n > 0 else 0.0,
            "selective_accuracy": round(selective_acc, 4),
            "selective_f1": round(selective_f1, 4),
            "citation_verification_rate": round(citation_verif_rate, 4),
            "hallucination_rate": round(hallucination_rate, 4),
            "avg_latency_ms": round(sum(latencies_ms) / n, 2) if n > 0 else 0.0,
        },
        "abstention_breakdown": abstention_breakdown,
    }

    BENCHMARK_OUTPUT_PATH.parent.mkdir(parents=True, exist_ok=True)
    with BENCHMARK_OUTPUT_PATH.open("w", encoding="utf-8") as f:
        json.dump(results, f, indent=2)

    print("\nSaved 3-stage benchmark results to", BENCHMARK_OUTPUT_PATH)
    print(json.dumps(results, indent=2))


if __name__ == "__main__":
    main()
