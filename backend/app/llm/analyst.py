"""Stage 2 placeholder: Evidence-grounded LLM analyst.

Teammates working on LLM prompting / Gemini integration can implement
structured JSON generation here using GEMINI_API_KEY from the environment.
"""

from __future__ import annotations

from dataclasses import dataclass

from app.schemas import AlertInput, CitedEvidence


@dataclass(frozen=True)
class AnalystDraft:
    """Unverified draft produced by Stage 2 before Stage 3 verification."""

    verdict: str
    confidence: float
    cited_evidence: list[CitedEvidence]
    explanation: str


def analyze_alert(alert: AlertInput) -> AnalystDraft:
    """Produce a structured, evidence-citing triage draft for `alert`.

    TODO(llm-team): Call Gemini with structured output schema and strict
    instructions to quote exact values from `alert.raw_payload`.
    """
    return AnalystDraft(
        verdict="needs_review",
        confidence=0.5,
        cited_evidence=[],
        explanation=f"Placeholder LLM analysis for alert '{alert.alert_id}'.",
    )

