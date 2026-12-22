"""FastAPI entrypoint for the AI-Based Threat Detection & Alert Triage API."""

from __future__ import annotations

import json
import os
from functools import lru_cache
from pathlib import Path
from typing import Any, Literal

from dotenv import load_dotenv
from fastapi import FastAPI, Query
from fastapi.middleware.cors import CORSMiddleware

from app.ml.classifier import is_model_available, load_metrics, predict_alert
from app.schemas import AlertInput, CitedEvidence, TriageResponse

load_dotenv()

REPO_ROOT = Path(__file__).resolve().parent.parent.parent
DATASET_PATH = (
    REPO_ROOT
    / "data"
    / "SecAlertBench"
    / "0x02. Processed SecAlertBench Dataset"
    / "secalertbench.json"
)

FALLBACK_MOCK_ALERTS: list[AlertInput] = [
    AlertInput(
        alert_id="SEC-MOCK-0001",
        title="Encoded PowerShell Execution via Parent Office Process",
        severity="critical",
        source="edr-crowdstrike",
        timestamp="2026-12-22T18:12:04Z",
        raw_payload={
            "rule_name": "Encoded PowerShell Execution",
            "attack_type": "Execution",
            "method": "POST",
            "proto": "http",
            "uri": "/powershell",
            "req_body": "powershell.exe -EncodedCommand JAB...",
        },
    )
]


def _parse_allowed_origins() -> list[str]:
    """Parse comma-separated CORS origins from ALLOWED_ORIGINS env var."""
    raw = os.getenv("ALLOWED_ORIGINS", "http://localhost:3000,http://127.0.0.1:3000")
    origins = [origin.strip() for origin in raw.split(",") if origin.strip()]
    return origins or ["http://localhost:3000"]


def _infer_severity(record: dict[str, Any]) -> Literal["low", "medium", "high", "critical"]:
    """Map SecAlertBench kill chain / attack metadata to a UI severity level."""
    kill_chain = str(record.get("kill_chain_all", "")).lower()
    attack_type = str(record.get("attack_type", "")).lower()
    if "漏洞利用" in kill_chain or "代码执行" in attack_type or "rce" in attack_type:
        return "critical"
    if "入侵" in kill_chain or "sql" in attack_type or "xss" in attack_type:
        return "high"
    if record.get("attack_type"):
        return "medium"
    return "low"


@lru_cache(maxsize=1)
def _load_secalertbench_records() -> list[dict[str, Any]]:
    """Load SecAlertBench records once if the local dataset file exists."""
    if not DATASET_PATH.exists():
        return []
    with DATASET_PATH.open("r", encoding="utf-8") as f:
        data = json.load(f)
    return data if isinstance(data, list) else []


def _record_to_alert_input(idx: int, record: dict[str, Any]) -> AlertInput:
    """Convert a raw SecAlertBench JSON record into an AlertInput schema."""
    payload = {k: v for k, v in record.items() if k != "Label"}
    rule_name = str(record.get("rule_name") or "").strip()
    attack_type = str(record.get("attack_type") or "").strip()
    method = str(record.get("method") or "").strip()
    uri = str(record.get("uri") or "").strip()

    title = rule_name or (f"{attack_type}: {method} {uri}".strip() if attack_type else f"SecAlertBench Event #{idx + 1}")
    source = str(record.get("proto") or "http").upper()

    return AlertInput(
        alert_id=f"SAB-{idx + 1:04d}",
        title=title[:140],
        severity=_infer_severity(record),
        source=source,
        raw_payload=payload,
    )


app = FastAPI(
    title="SecAlertBench Triage API",
    version="0.2.0",
    description="Evidence-grounded 3-stage threat detection and alert triage service.",
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=_parse_allowed_origins(),
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


@app.get("/health")
def health_check() -> dict[str, Any]:
    """Liveness probe for local dev, Render, and Railway."""
    return {
        "status": "ok",
        "service": "secalertbench-triage-api",
        "stage1_model_loaded": is_model_available(),
        "dataset_loaded": DATASET_PATH.exists(),
    }


@app.get("/api/alerts", response_model=list[AlertInput])
def get_alerts(limit: int = Query(default=20, ge=1, le=200)) -> list[AlertInput]:
    """Return real alerts from local SecAlertBench, or fallback mock alerts."""
    records = _load_secalertbench_records()
    if not records:
        return FALLBACK_MOCK_ALERTS[:limit]
    return [_record_to_alert_input(idx, rec) for idx, rec in enumerate(records[:limit])]


@app.get("/api/metrics")
def get_metrics() -> dict[str, Any]:
    """Return saved Stage 1 XGBoost evaluation metrics from metrics.json."""
    metrics = load_metrics()
    if metrics is None:
        return {"available": False, "detail": "metrics.json not found. Run scripts/train_xgboost.py."}
    return {"available": True, **metrics}


@app.post("/api/triage", response_model=TriageResponse)
def triage_alert(alert: AlertInput) -> TriageResponse:
    """Run Stage 1 XGBoost pre-filter on an alert; Stage 2 & 3 remain placeholders."""
    sample_evidence = _build_evidence_preview(alert.raw_payload)

    if is_model_available():
        stage1 = predict_alert(alert.raw_payload)
        score = float(stage1["stage1_score"])
        verdict = "true_positive" if stage1["stage1_label"] == "true_positive" else "false_positive"
        confidence = round(score if verdict == "true_positive" else 1.0 - score, 4)

        return TriageResponse(
            alert_id=alert.alert_id,
            verdict=verdict,
            confidence=confidence,
            cited_evidence=sample_evidence,
            verification_passed=False,
            explanation=(
                f"Stage 1 XGBoost scored '{alert.title}' at P(Attack)={score:.2%}. "
                "Stage 2 (LLM Analyst) and Stage 3 (Programmatic Verifier) are Phase 2 placeholders."
            ),
            stage_metadata={
                "mode": "stage1_xgboost",
                "stage1_score": score,
                "stage1_label": stage1["stage1_label"],
                "stage2_llm_model": "placeholder (Phase 2)",
                "stage3_verifier": "placeholder (Phase 2)",
            },
        )

    is_high_risk = alert.severity in ("high", "critical")
    return TriageResponse(
        alert_id=alert.alert_id,
        verdict="true_positive" if is_high_risk else "false_positive",
        confidence=0.87 if is_high_risk else 0.78,
        cited_evidence=sample_evidence,
        verification_passed=False,
        explanation=(
            f"[MOCK] Stage 1 model not trained yet. Alert '{alert.title}' was scored "
            "using fallback severity heuristics."
        ),
        stage_metadata={
            "mode": "mock_fallback",
            "stage1_score": 0.87 if is_high_risk else 0.22,
            "stage2_llm_model": "placeholder (Phase 2)",
            "stage3_verifier": "placeholder (Phase 2)",
        },
    )


def _build_evidence_preview(raw_payload: dict[str, Any]) -> list[CitedEvidence]:
    """Extract up to 3 non-empty fields from raw_payload as preview citations."""
    preferred_keys = ("rule_name", "attack_type", "uri", "parameter", "req_body", "method")
    evidence: list[CitedEvidence] = []

    for key in preferred_keys:
        val = raw_payload.get(key)
        if val is not None and str(val).strip():
            evidence.append(
                CitedEvidence(
                    field_path=key,
                    quoted_value=str(val)[:200],
                    rationale=f"Stage 1 feature input from '{key}' (Phase 2 Stage 2/3 will verify LLM citations).",
                )
            )
        if len(evidence) >= 3:
            break

    if not evidence:
        for key, value in list(raw_payload.items())[:3]:
            evidence.append(
                CitedEvidence(
                    field_path=str(key),
                    quoted_value=str(value)[:200],
                    rationale=f"Alert telemetry field '{key}'.",
                )
            )
    return evidence
