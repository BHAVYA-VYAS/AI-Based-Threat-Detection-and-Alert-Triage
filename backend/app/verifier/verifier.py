"""Stage 3 placeholder: Programmatic evidence verifier & abstention gate.

Teammates working on verification can implement deterministic field-path and
substring checks against `alert.raw_payload`, overriding the verdict to
`needs_review` (abstention) if any citation is hallucinated or ungrounded.
"""

from __future__ import annotations

from dataclasses import dataclass

from app.schemas import AlertInput, CitedEvidence


@dataclass(frozen=True)
class VerificationResult:
    """Outcome of Stage 3 programmatic citation checks."""

    passed: bool
    failed_citations: list[str]
    abstain: bool


def verify_citations(alert: AlertInput, citations: list[CitedEvidence]) -> VerificationResult:
    """Verify every cited evidence span exists in `alert.raw_payload`.

    TODO(verifier-team): Traverse dot-notation `field_path` in `alert.raw_payload`
    and confirm `quoted_value` matches the underlying alert telemetry.
    """
    _ = alert
    _ = citations
    return VerificationResult(passed=True, failed_citations=[], abstain=False)

