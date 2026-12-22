"""Stage 3: Programmatic Evidence Verifier & Calibrated Abstention Gate."""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any, Literal

from app.schemas import CitedEvidence

CONFIDENCE_THRESHOLD = 0.75
STAGE1_HIGH_ATTACK = 0.85
STAGE1_LOW_ATTACK = 0.15


@dataclass(frozen=True)
class Stage3Outcome:
    """Deterministic verification and abstention gate result."""

    final_verdict: Literal[
        "true_positive",
        "false_positive",
        "needs_human_review",
        "human_escalation",
    ]
    verification_passed: bool
    verified_count: int
    annotated_citations: list[CitedEvidence]
    hallucinated_citations: list[CitedEvidence]
    abstention_reason: str | None


def _normalize(text: str) -> str:
    """Collapse whitespace and lowercase for normalized substring matching."""
    return re.sub(r"\s+", " ", text).strip().lower()


def _resolve_field(raw_payload: dict[str, Any], field_path: str) -> tuple[bool, Any]:
    """Look up `field_path` directly or via dot-notation in `raw_payload`."""
    if field_path in raw_payload:
        return True, raw_payload[field_path]

    current: Any = raw_payload
    for part in field_path.split("."):
        if isinstance(current, dict) and part in current:
            current = current[part]
        else:
            return False, None
    return True, current


def _is_citation_grounded(raw_payload: dict[str, Any], citation: CitedEvidence) -> bool:
    """Check that citation.field exists and citation.value is a substring of its raw value."""
    field_name = citation.field.strip()
    cited_val = citation.value.strip()
    if not field_name or not cited_val:
        return False

    exists, raw_val = _resolve_field(raw_payload, field_name)
    if not exists or raw_val is None:
        return False

    raw_str = str(raw_val)
    if cited_val in raw_str:
        return True

    return _normalize(cited_val) in _normalize(raw_str)


def verify_and_gate(
    raw_payload: dict[str, Any],
    citations: list[CitedEvidence],
    llm_verdict: Literal["true_positive", "false_positive", "needs_human_review"],
    llm_confidence: float,
    stage1_score: float,
) -> Stage3Outcome:
    """Verify every cited evidence span against `raw_payload` and apply the abstention gate.

    Abstains (`human_escalation`) if:
      1. Any cited evidence fails verification (`verification_passed == False`), OR
      2. LLM verdict is `needs_human_review` or `llm_confidence < 0.75`, OR
      3. Stage 1 XGBoost and Stage 2 LLM strongly disagree.
    """
    annotated: list[CitedEvidence] = []
    hallucinated: list[CitedEvidence] = []
    verified_count = 0

    for item in citations:
        is_valid = _is_citation_grounded(raw_payload, item)
        checked = CitedEvidence(
            field=item.field,
            value=item.value,
            reason=item.reason,
            verified=is_valid,
        )
        annotated.append(checked)
        if is_valid:
            verified_count += 1
        else:
            hallucinated.append(checked)

    verification_passed = len(hallucinated) == 0

    reasons: list[str] = []
    if not verification_passed:
        bad_fields = ", ".join(c.field for c in hallucinated)
        reasons.append(
            f"Hallucinated or ungrounded citation(s) detected in field(s): {bad_fields}."
        )

    if llm_verdict == "needs_human_review":
        reasons.append("Stage 2 LLM requested human review.")
    elif llm_confidence < CONFIDENCE_THRESHOLD:
        reasons.append(
            f"Confidence {llm_confidence:.2f} is below the {CONFIDENCE_THRESHOLD:.2f} auto-triage threshold."
        )

    if stage1_score > STAGE1_HIGH_ATTACK and llm_verdict == "false_positive":
        reasons.append(
            f"Strong Stage 1/Stage 2 disagreement: Stage 1 P(Attack)={stage1_score:.2f} vs LLM false_positive."
        )
    elif stage1_score < STAGE1_LOW_ATTACK and llm_verdict == "true_positive":
        reasons.append(
            f"Strong Stage 1/Stage 2 disagreement: Stage 1 P(Attack)={stage1_score:.2f} vs LLM true_positive."
        )

    if reasons:
        return Stage3Outcome(
            final_verdict="human_escalation",
            verification_passed=verification_passed,
            verified_count=verified_count,
            annotated_citations=annotated,
            hallucinated_citations=hallucinated,
            abstention_reason=" ".join(reasons),
        )

    return Stage3Outcome(
        final_verdict=llm_verdict,
        verification_passed=verification_passed,
        verified_count=verified_count,
        annotated_citations=annotated,
        hallucinated_citations=[],
        abstention_reason=None,
    )

