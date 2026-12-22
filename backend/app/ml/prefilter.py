"""Stage 1 placeholder: XGBoost pre-filter for fast noise reduction.

Teammates working on ML can implement feature extraction and model inference
here without touching Stage 2 (llm/) or Stage 3 (verifier/).
"""

from __future__ import annotations

from dataclasses import dataclass

from app.schemas import AlertInput


@dataclass(frozen=True)
class PreFilterResult:
    """Output contract for Stage 1 ML pre-filter."""

    risk_score: float
    escalate_to_llm: bool
    model_version: str = "placeholder-v0"


def run_prefilter(alert: AlertInput) -> PreFilterResult:
    """Score an incoming alert and decide whether to escalate to Stage 2 LLM.

    TODO(ml-team): Load trained XGBoost artifact (kept outside Git via .gitignore)
    and compute calibrated probability from `alert.raw_payload`.
    """
    default_score = 0.85 if alert.severity in ("high", "critical") else 0.25
    return PreFilterResult(risk_score=default_score, escalate_to_llm=True)

