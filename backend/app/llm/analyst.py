"""Stage 2: Evidence-grounded LLM analyst using Google Gemini (gemini-3.5-flash-lite)."""

from __future__ import annotations

import json
import os
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Literal

from dotenv import load_dotenv
from pydantic import BaseModel, Field

from app.schemas import AlertInput, CitedEvidence

BACKEND_ENV_PATH = Path(__file__).resolve().parent.parent.parent / ".env"
load_dotenv(dotenv_path=BACKEND_ENV_PATH)

GEMINI_MODEL = "gemini-3.5-flash-lite"


class _LLMCitation(BaseModel):
    field: str = Field(..., description="Exact key name from raw_payload.")
    value: str = Field(..., description="Exact substring copied verbatim from that field.")
    reason: str = Field(..., description="Brief explanation of why this value matters.")


class _LLMAnalysisSchema(BaseModel):
    verdict: Literal["true_positive", "false_positive", "needs_human_review"]
    confidence: float = Field(..., ge=0.0, le=1.0)
    explanation: str = Field(..., description="Concise 2-3 sentence SOC analyst reasoning.")
    cited_evidence: list[_LLMCitation] = Field(default_factory=list)


@dataclass(frozen=True)
class AnalystResult:
    """Structured output from Stage 2 LLM (or graceful Stage 1 fallback)."""

    verdict: Literal["true_positive", "false_positive", "needs_human_review"]
    confidence: float
    explanation: str
    cited_evidence: list[CitedEvidence]
    used_fallback: bool = False
    fallback_reason: str | None = None
    model_name: str = GEMINI_MODEL


def _build_fallback_citations(raw_payload: dict[str, Any]) -> list[CitedEvidence]:
    """Extract up to 3 non-empty fields from raw_payload for fallback mode."""
    preferred_keys = ("rule_name", "attack_type", "uri", "parameter", "req_body", "method")
    citations: list[CitedEvidence] = []

    for key in preferred_keys:
        val = raw_payload.get(key)
        if val is not None and str(val).strip():
            citations.append(
                CitedEvidence(
                    field=key,
                    value=str(val)[:200],
                    reason=f"Stage 1 fallback telemetry from '{key}'.",
                    verified=True,
                )
            )
        if len(citations) >= 3:
            break

    if not citations:
        for key, value in list(raw_payload.items())[:3]:
            val_str = str(value).strip()
            if val_str:
                citations.append(
                    CitedEvidence(
                        field=str(key),
                        value=val_str[:200],
                        reason=f"Stage 1 fallback telemetry from '{key}'.",
                        verified=True,
                    )
                )
    return citations


def _fallback_from_stage1(
    alert: AlertInput,
    stage1_score: float,
    reason: str,
) -> AnalystResult:
    """Graceful fallback to Stage 1 XGBoost result when Gemini is unavailable."""
    verdict: Literal["true_positive", "false_positive"] = (
        "true_positive" if stage1_score >= 0.5 else "false_positive"
    )
    confidence = round(stage1_score if verdict == "true_positive" else 1.0 - stage1_score, 4)

    return AnalystResult(
        verdict=verdict,
        confidence=confidence,
        explanation=(
            f"Stage 1 XGBoost classified '{alert.title}' as {verdict.replace('_', ' ')} "
            f"(P(Attack)={stage1_score:.2%}). Stage 2 LLM fallback active: {reason}"
        ),
        cited_evidence=_build_fallback_citations(alert.raw_payload),
        used_fallback=True,
        fallback_reason=reason,
        model_name="stage1_fallback",
    )


def analyze_alert(
    alert: AlertInput,
    stage1_score: float,
    threat_intel: dict[str, Any] | None = None,
    context_rules: list[str] | None = None,
) -> AnalystResult:
    """Analyze an alert + Stage 1 score + Threat Intel with Gemini 2.5 Flash.

    Falls back gracefully to Stage 1 results if GEMINI_API_KEY is missing or
    if the Gemini API call fails/rate-limits.
    """
    load_dotenv(dotenv_path=BACKEND_ENV_PATH)
    api_key = os.getenv("GEMINI_API_KEY", "").strip()
    if not api_key:
        return _fallback_from_stage1(
            alert,
            stage1_score,
            "GEMINI_API_KEY is not configured in backend/.env.",
        )

    intel_block = (
        f"\nThreat Intel Enrichment (threat_intel):\n{json.dumps(threat_intel, ensure_ascii=False, indent=2)}\n"
        if threat_intel
        else ""
    )

    rules_block = ""
    if context_rules:
        rules_block = (
            "\nANALYST CONTEXT RULES (follow these organization-specific policies):\n"
            + "\n".join(f"- {r}" for r in context_rules)
            + "\n"
        )

    prompt = (
        "You are a Tier-2 SOC Analyst performing evidence-grounded alert triage.\n"
        "Analyze the security alert payload below along with the Stage 1 ML pre-filter score "
        "and Threat Intel enrichment.\n\n"
        "STRICT GROUNDING RULES:\n"
        "1. In `cited_evidence`, cite ONLY exact key names from `raw_payload` (or `threat_intel.summary`) as `field`, "
        "and copy ONLY exact substrings/values verbatim from that field's value as `value`.\n"
        "2. Do NOT paraphrase, truncate with ellipses, or invent field names or values.\n"
        "3. Keep `explanation` to 2-3 concise, technical sentences.\n"
        "4. If evidence is ambiguous or insufficient, set `verdict` to `needs_human_review`.\n"
        f"{rules_block}\n"
        f"Alert ID: {alert.alert_id}\n"
        f"Title: {alert.title}\n"
        f"Severity: {alert.severity}\n"
        f"Source: {alert.source}\n"
        f"Stage 1 XGBoost P(Attack): {stage1_score:.4f}\n"
        f"{intel_block}"
        f"raw_payload:\n{json.dumps(alert.raw_payload, ensure_ascii=False, indent=2)}"
    )

    try:
        from google import genai
        from google.genai import types

        client = genai.Client(api_key=api_key)
        retry_delays = (1.5, 3.0)
        response = None
        last_exc: Exception | None = None

        for attempt in range(len(retry_delays) + 1):
            try:
                response = client.models.generate_content(
                    model=GEMINI_MODEL,
                    contents=prompt,
                    config=types.GenerateContentConfig(
                        response_mime_type="application/json",
                        response_schema=_LLMAnalysisSchema,
                        temperature=0.1,
                    ),
                )
                break
            except Exception as exc:  # noqa: BLE001
                last_exc = exc
                err_upper = str(exc).upper()
                is_transient = any(
                    token in err_upper
                    for token in ("503", "UNAVAILABLE", "429", "RESOURCE_EXHAUSTED")
                )
                if is_transient and attempt < len(retry_delays):
                    time.sleep(retry_delays[attempt])
                    continue
                raise

        if response is None and last_exc is not None:
            raise last_exc

        raw_text = response.text or ""
        parsed = _LLMAnalysisSchema.model_validate_json(raw_text)
        citations = [
            CitedEvidence(
                field=item.field,
                value=item.value,
                reason=item.reason,
                verified=True,  # Evaluated deterministically in Stage 3
            )
            for item in parsed.cited_evidence
        ]

        return AnalystResult(
            verdict=parsed.verdict,
            confidence=round(float(parsed.confidence), 4),
            explanation=parsed.explanation.strip(),
            cited_evidence=citations,
            used_fallback=False,
            fallback_reason=None,
            model_name=GEMINI_MODEL,
        )
    except Exception as exc:  # noqa: BLE001 — graceful fallback for rate limits / network / SDK errors
        return _fallback_from_stage1(
            alert,
            stage1_score,
            f"Gemini API unavailable ({type(exc).__name__}: {exc}).",
        )
