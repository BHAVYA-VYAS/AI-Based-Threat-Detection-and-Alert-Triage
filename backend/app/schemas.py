"""Pydantic request and response schemas for the alert triage API."""

from __future__ import annotations

from typing import Any, Literal

from pydantic import BaseModel, Field


class AlertInput(BaseModel):
    """Normalized security alert payload submitted for 3-stage triage."""

    alert_id: str = Field(..., description="Unique alert identifier (e.g., from SecAlertBench).")
    title: str = Field(..., description="Short alert title or rule name.")
    severity: Literal["low", "medium", "high", "critical"] = Field(
        default="medium",
        description="Initial SIEM/EDR severity classification.",
    )
    source: str = Field(default="siem", description="Telemetry source (e.g., EDR, firewall, SIEM).")
    timestamp: str | None = Field(default=None, description="ISO-8601 event timestamp.")
    raw_payload: dict[str, Any] = Field(
        default_factory=dict,
        description="Raw alert fields used for ML features and programmatic citation verification.",
    )


class CitedEvidence(BaseModel):
    """A single evidence span cited by the Stage 2 LLM and checked by Stage 3."""

    field_path: str = Field(..., description="Dot-notation path in raw_payload (e.g., 'process.command_line').")
    quoted_value: str = Field(..., description="Exact value quoted from the alert payload.")
    rationale: str = Field(..., description="Why this field supports the triage verdict.")


class TriageResponse(BaseModel):
    """Structured, evidence-grounded triage output returned by /api/triage."""

    alert_id: str
    verdict: Literal["true_positive", "false_positive", "needs_review"] = Field(
        ...,
        description="Final triage verdict after Stage 3 verification & abstention gate.",
    )
    confidence: float = Field(..., ge=0.0, le=1.0, description="Calibrated confidence score [0.0, 1.0].")
    cited_evidence: list[CitedEvidence] = Field(
        default_factory=list,
        description="Evidence spans grounded in raw_payload.",
    )
    verification_passed: bool = Field(
        ...,
        description="True when Stage 3 confirms all cited_evidence spans match raw_payload.",
    )
    explanation: str = Field(..., description="Concise, analyst-ready summary grounded in cited evidence.")
    stage_metadata: dict[str, Any] = Field(
        default_factory=dict,
        description="Optional per-stage telemetry (e.g., ml_score, mode, latency_ms).",
    )

