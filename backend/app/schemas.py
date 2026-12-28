"""Pydantic request and response schemas for the 3-stage alert triage API."""

from __future__ import annotations

from typing import Any, Literal

from pydantic import BaseModel, Field


class AlertInput(BaseModel):
    """Normalized security alert payload submitted for 3-stage triage."""

    alert_id: str = Field(..., description="Unique alert identifier (e.g., from SecAlertBench).")
    title: str = Field(..., description="Original alert title or rule name.")
    display_title: str | None = Field(
        default=None,
        description="Clean English display title for UI and SOAR notifications.",
    )
    severity: Literal["low", "medium", "high", "critical"] = Field(
        default="medium",
        description="Initial SIEM/EDR severity classification.",
    )
    source: str = Field(default="siem", description="Telemetry source (e.g., EDR, firewall, SIEM).")
    timestamp: str | None = Field(default=None, description="ISO-8601 event timestamp.")
    is_live: bool = Field(
        default=False,
        description="True when ingested via POST /api/ingest live webhook.",
    )
    raw_payload: dict[str, Any] = Field(
        default_factory=dict,
        description="Raw alert fields used for ML features and programmatic citation verification.",
    )


class CitedEvidence(BaseModel):
    """A single evidence span cited by the Stage 2 LLM and checked by Stage 3."""

    field: str = Field(..., description="Field name or dot-path in raw_payload.")
    value: str = Field(..., description="Exact substring/value quoted from the alert payload.")
    reason: str = Field(..., description="Why this field supports the triage verdict.")
    verified: bool = Field(
        default=True,
        description="True when Stage 3 confirms this citation exists in raw_payload.",
    )


class TriageResponse(BaseModel):
    """Structured, evidence-grounded triage output returned by /api/triage."""

    alert_id: str
    verdict: Literal[
        "true_positive",
        "false_positive",
        "needs_human_review",
        "human_escalation",
    ] = Field(
        ...,
        description="Final triage verdict after Stage 3 verification & abstention gate.",
    )
    confidence: float = Field(..., ge=0.0, le=1.0, description="Calibrated confidence score [0.0, 1.0].")
    cited_evidence: list[CitedEvidence] = Field(
        default_factory=list,
        description="Evidence spans cited by Stage 2 and annotated by Stage 3.",
    )
    verification_passed: bool = Field(
        ...,
        description="True when Stage 3 confirms all cited_evidence spans match raw_payload.",
    )
    verified_count: int = Field(
        default=0,
        description="Number of cited_evidence items verified against raw_payload.",
    )
    explanation: str = Field(..., description="Concise SOC analyst reasoning.")
    stage1_score: float = Field(
        ...,
        ge=0.0,
        le=1.0,
        description="Stage 1 XGBoost probability of Attack / True Positive.",
    )
    hallucinated_citations: list[CitedEvidence] = Field(
        default_factory=list,
        description="Citations that failed Stage 3 programmatic verification.",
    )
    abstention_reason: str | None = Field(
        default=None,
        description="Explanation when Stage 3 escalates the alert to human_escalation.",
    )
    pipeline_mode: str = Field(
        default="full_3_stage",
        description="Execution mode (e.g., full_3_stage, stage1_fallback, mock_fallback).",
    )
    threat_intel: dict[str, Any] | None = Field(
        default=None,
        description="Source IP (sip) threat intelligence enrichment summary.",
    )
    stage_metadata: dict[str, Any] = Field(
        default_factory=dict,
        description="Per-stage telemetry and diagnostic details.",
    )


class SOARExecuteRequest(BaseModel):
    """Request payload for executing a SOAR response action."""

    action: Literal["block_ip", "send_webhook", "escalate_ticket"]
    alert_id: str
    sip: str | None = None
    title: str | None = None
    verdict: str | None = None
    stage1_score: float | None = None
    confidence: float | None = None
    threat_intel: dict[str, Any] | None = None
    details: str | None = None
