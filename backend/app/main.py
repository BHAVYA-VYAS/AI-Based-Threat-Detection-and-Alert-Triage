"""FastAPI entrypoint for the AI-Based Threat Detection & Alert Triage API."""

from __future__ import annotations

import os
from typing import Any

from dotenv import load_dotenv
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from app.schemas import AlertInput, CitedEvidence, TriageResponse

load_dotenv()


def _parse_allowed_origins() -> list[str]:
    """Parse comma-separated CORS origins from ALLOWED_ORIGINS env var."""
    raw = os.getenv("ALLOWED_ORIGINS", "http://localhost:3000,http://127.0.0.1:3000")
    origins = [origin.strip() for origin in raw.split(",") if origin.strip()]
    return origins or ["http://localhost:3000"]


app = FastAPI(
    title="SecAlertBench Triage API",
    version="0.1.0",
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
def health_check() -> dict[str, str]:
    """Liveness probe for local dev, Render, and Railway."""
    return {"status": "ok", "service": "secalertbench-triage-api", "mode": "mock"}


@app.post("/api/triage", response_model=TriageResponse)
def triage_alert(alert: AlertInput) -> TriageResponse:
    """Run mock 3-stage triage on an incoming security alert.

    In Step 1, this returns a deterministic, schema-valid sample response
    referencing fields from `alert.raw_payload` when present so the frontend
    Investigation View and teammates can develop against a live contract.
    """
    sample_evidence = _build_mock_evidence(alert.raw_payload)
    is_high_risk = alert.severity in ("high", "critical")

    return TriageResponse(
        alert_id=alert.alert_id,
        verdict="true_positive" if is_high_risk else "false_positive",
        confidence=0.87 if is_high_risk else 0.78,
        cited_evidence=sample_evidence,
        verification_passed=True,
        explanation=(
            f"[MOCK] Alert '{alert.title}' ({alert.severity.upper()}) from {alert.source} "
            "was evaluated against local payload evidence. Stage 1-3 models are not yet wired."
        ),
        stage_metadata={
            "mode": "mock",
            "stage1_ml_score": 0.91 if is_high_risk else 0.14,
            "stage2_llm_model": "placeholder",
            "stage3_verifier_checks": len(sample_evidence),
        },
    )


def _build_mock_evidence(raw_payload: dict[str, Any]) -> list[CitedEvidence]:
    """Extract up to 3 top-level fields from raw_payload as mock cited evidence."""
    if not raw_payload:
        return [
            CitedEvidence(
                field_path="process.command_line",
                quoted_value="powershell.exe -EncodedCommand JAB...",
                rationale="Mock indicator: encoded PowerShell execution pattern.",
            )
        ]

    evidence: list[CitedEvidence] = []
    for key, value in list(raw_payload.items())[:3]:
        evidence.append(
            CitedEvidence(
                field_path=str(key),
                quoted_value=str(value),
                rationale=f"Mock citation grounded in alert field '{key}'.",
            )
        )
    return evidence

