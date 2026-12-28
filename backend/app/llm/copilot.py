"""Follow-up Case Copilot for interactive analyst Q&A on an alert."""

from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any

from dotenv import load_dotenv

BACKEND_ENV_PATH = Path(__file__).resolve().parent.parent.parent / ".env"
load_dotenv(dotenv_path=BACKEND_ENV_PATH)

GEMINI_MODEL = "gemini-2.5-flash"


def ask_alert_copilot(
    *,
    alert_id: str,
    title: str,
    severity: str,
    raw_payload: dict[str, Any],
    question: str,
    triage_data: dict[str, Any] | None = None,
    threat_intel: dict[str, Any] | None = None,
    sibling_alerts: list[dict[str, Any]] | None = None,
    history: list[dict[str, Any]] | None = None,
) -> str:
    """Answer an analyst follow-up question grounded in alert telemetry, triage, and intel."""
    load_dotenv(dotenv_path=BACKEND_ENV_PATH)
    api_key = os.getenv("GEMINI_API_KEY", "").strip()
    if not api_key:
        return (
            "Gemini API key is not configured in backend/.env. "
            "Based on local telemetry, review the Stage 1 score, Threat Intel card, "
            "and Cited Evidence fields to assess this alert."
        )

    history_text = ""
    if history:
        recent = history[-6:]
        history_text = "\nPrior Q&A:\n" + "\n".join(
            f"- {m['role'].upper()}: {m['content']}" for m in recent
        )

    siblings_text = ""
    if sibling_alerts:
        siblings_text = "\nRelated Alerts from Same Source IP:\n" + json.dumps(
            [
                {
                    "alert_id": s.get("alert_id"),
                    "title": s.get("display_title") or s.get("title"),
                    "timestamp": s.get("timestamp"),
                }
                for s in sibling_alerts[:5]
            ],
            ensure_ascii=False,
        )

    prompt = (
        "You are an expert Tier-3 SOC Copilot assisting an analyst investigating an alert.\n"
        "Answer concisely (3-5 sentences max), citing exact fields from the telemetry/intel below.\n"
        "Never invent indicators not present in the context.\n\n"
        f"Alert ID: {alert_id}\n"
        f"Title: {title}\n"
        f"Severity: {severity}\n"
        f"Triage Summary: {json.dumps(triage_data or {}, ensure_ascii=False)}\n"
        f"Threat Intel: {json.dumps(threat_intel or {}, ensure_ascii=False)}\n"
        f"Raw Payload: {json.dumps(raw_payload, ensure_ascii=False)}\n"
        f"{siblings_text}"
        f"{history_text}\n\n"
        f"Analyst Question: {question}"
    )

    try:
        from google import genai

        client = genai.Client(api_key=api_key)
        response = client.models.generate_content(model=GEMINI_MODEL, contents=prompt)
        answer = (response.text or "").strip()
        return answer or "No response returned by Gemini. Please try again."
    except Exception as exc:  # noqa: BLE001
        return (
            f"Copilot temporarily unavailable ({type(exc).__name__}). "
            "If Gemini is rate-limited (429/503), wait a moment and retry."
        )

