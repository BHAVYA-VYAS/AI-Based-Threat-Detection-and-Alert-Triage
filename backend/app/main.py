"""FastAPI entrypoint for the AI-Based Threat Detection & Alert Triage API."""

from __future__ import annotations

import hmac
import json
import logging
import os
from datetime import datetime, timezone
from functools import lru_cache
from pathlib import Path
from typing import Any, Literal

from dotenv import load_dotenv
from fastapi import Body, FastAPI, Header, HTTPException, Query
from fastapi.middleware.cors import CORSMiddleware

from app.enrichment.threat_intel import enrich_ip, extract_source_ip
from app.llm.analyst import analyze_alert
from app.ml.classifier import (
    is_model_available,
    load_benchmark_results,
    load_metrics,
    predict_alert,
)
from app.schemas import AlertInput, SOARExecuteRequest, TriageResponse
from app.soar.actions import execute_soar_action, get_audit_logs, get_blocklist
from app.utils.labels import get_english_display_title
from app.verifier.evidence_verifier import verify_and_gate

BACKEND_ENV_PATH = Path(__file__).resolve().parent.parent / ".env"
load_dotenv(dotenv_path=BACKEND_ENV_PATH)

logger = logging.getLogger("secalertbench.api")
if not os.getenv("INGEST_API_KEY", "").strip():
    logger.warning(
        "INGEST_API_KEY is not set; POST /api/ingest is running without authentication (local dev mode)."
    )

REPO_ROOT = Path(__file__).resolve().parent.parent.parent
DATASET_PATH = (
    REPO_ROOT
    / "data"
    / "SecAlertBench"
    / "0x02. Processed SecAlertBench Dataset"
    / "secalertbench.json"
)

# In-memory store for webhook-ingested live alerts (newest first)
_LIVE_ALERTS: list[AlertInput] = []
_LIVE_COUNTER = 0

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
            "sip": "185.220.101.47",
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


def _record_to_alert_input(
    idx: int,
    record: dict[str, Any],
    *,
    alert_id_override: str | None = None,
    is_live: bool = False,
) -> AlertInput:
    """Convert a raw SecAlertBench JSON record into an AlertInput schema."""
    payload = {k: v for k, v in record.items() if k != "Label"}
    rule_name = str(record.get("rule_name") or "").strip()
    attack_type = str(record.get("attack_type") or "").strip()
    method = str(record.get("method") or "").strip()
    uri = str(record.get("uri") or "").strip()

    title = rule_name or (
        f"{attack_type}: {method} {uri}".strip()
        if attack_type
        else f"SecAlertBench Event #{idx + 1}"
    )
    display_title = get_english_display_title(record, fallback_index=idx)
    source = str(record.get("proto") or "http").upper()

    return AlertInput(
        alert_id=alert_id_override or f"SAB-{idx + 1:04d}",
        title=title[:140],
        display_title=display_title,
        severity=_infer_severity(record),
        source=source,
        timestamp=datetime.now(timezone.utc).isoformat() if is_live else None,
        is_live=is_live,
        raw_payload=payload,
    )


app = FastAPI(
    title="SecAlertBench Triage API",
    version="0.4.0",
    description="Evidence-grounded 3-stage threat detection, enrichment, and SOAR triage service.",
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
        "gemini_configured": bool(os.getenv("GEMINI_API_KEY", "").strip()),
        "live_alerts_count": len(_LIVE_ALERTS),
    }


@app.get("/api/alerts", response_model=list[AlertInput])
def get_alerts(limit: int = Query(default=20, ge=1, le=200)) -> list[AlertInput]:
    """Return live ingested alerts (newest first) followed by SecAlertBench alerts."""
    combined: list[AlertInput] = list(_LIVE_ALERTS[:limit])
    remaining = limit - len(combined)
    if remaining <= 0:
        return combined

    records = _load_secalertbench_records()
    if not records:
        combined.extend(FALLBACK_MOCK_ALERTS[:remaining])
        return combined

    combined.extend(
        _record_to_alert_input(idx, rec) for idx, rec in enumerate(records[:remaining])
    )
    return combined


@app.get("/api/metrics")
def get_metrics() -> dict[str, Any]:
    """Return saved Stage 1 XGBoost metrics and 3-stage benchmark results."""
    metrics = load_metrics()
    benchmark_3stage = load_benchmark_results()
    if metrics is None:
        return {
            "available": False,
            "detail": "metrics.json not found. Run scripts/train_xgboost.py.",
            "benchmark_3stage": benchmark_3stage,
        }
    return {"available": True, **metrics, "benchmark_3stage": benchmark_3stage}


@app.post("/api/triage", response_model=TriageResponse)
def triage_alert(alert: AlertInput) -> TriageResponse:
    """Run full 3-stage pipeline with Threat Intel enrichment."""
    threat_intel = enrich_ip(alert.raw_payload)

    model_ready = is_model_available()
    if model_ready:
        stage1 = predict_alert(alert.raw_payload)
        stage1_score = float(stage1["stage1_score"])
        stage1_label = str(stage1["stage1_label"])
    else:
        is_high = alert.severity in ("high", "critical")
        stage1_score = 0.87 if is_high else 0.22
        stage1_label = "true_positive" if is_high else "false_positive"

    stage2 = analyze_alert(alert, stage1_score, threat_intel=threat_intel)

    verification_context = {**alert.raw_payload, "threat_intel": threat_intel}
    stage3 = verify_and_gate(
        raw_payload=verification_context,
        citations=stage2.cited_evidence,
        llm_verdict=stage2.verdict,
        llm_confidence=stage2.confidence,
        stage1_score=stage1_score,
    )

    if not model_ready:
        pipeline_mode = "mock_stage1_fallback"
    elif stage2.used_fallback:
        pipeline_mode = "stage1_fallback"
    else:
        pipeline_mode = "full_3_stage"

    return TriageResponse(
        alert_id=alert.alert_id,
        verdict=stage3.final_verdict,
        confidence=stage2.confidence,
        cited_evidence=stage3.annotated_citations,
        verification_passed=stage3.verification_passed,
        verified_count=stage3.verified_count,
        explanation=stage2.explanation,
        stage1_score=stage1_score,
        hallucinated_citations=stage3.hallucinated_citations,
        abstention_reason=stage3.abstention_reason,
        pipeline_mode=pipeline_mode,
        threat_intel=threat_intel,
        stage_metadata={
            "stage1_score": stage1_score,
            "stage1_label": stage1_label,
            "stage2_model": stage2.model_name,
            "stage2_verdict": stage2.verdict,
            "stage2_used_fallback": stage2.used_fallback,
            "stage2_fallback_reason": stage2.fallback_reason,
            "stage3_verified_count": stage3.verified_count,
            "stage3_hallucinated_count": len(stage3.hallucinated_citations),
        },
    )


@app.post("/api/ingest")
def ingest_alert(
    body: dict[str, Any] = Body(...),
    auto_triage: bool = Query(default=True),
    x_api_key: str | None = Header(default=None, alias="X-API-Key"),
) -> dict[str, Any]:
    """Ingest a live alert JSON payload, prepend to the queue, and optionally auto-triage."""
    expected_key = os.getenv("INGEST_API_KEY", "").strip()
    if expected_key:
        if not x_api_key or not hmac.compare_digest(x_api_key, expected_key):
            raise HTTPException(status_code=401, detail="Unauthorized: invalid or missing X-API-Key")

    global _LIVE_COUNTER
    _LIVE_COUNTER += 1

    # Support either { "payload": {...}, "auto_triage": bool } or flat raw alert JSON
    if "payload" in body and isinstance(body["payload"], dict):
        raw_record = body["payload"]
        if "auto_triage" in body:
            auto_triage = bool(body["auto_triage"])
    else:
        raw_record = body

    alert_id = f"LIVE-{_LIVE_COUNTER:04d}"
    alert = _record_to_alert_input(
        _LIVE_COUNTER - 1,
        raw_record,
        alert_id_override=alert_id,
        is_live=True,
    )
    _LIVE_ALERTS.insert(0, alert)
    if len(_LIVE_ALERTS) > 100:
        del _LIVE_ALERTS[100:]

    triage_result: TriageResponse | None = None
    soar_auto_action: dict[str, Any] | None = None

    if auto_triage:
        triage_result = triage_alert(alert)
        if triage_result.verdict == "true_positive" and triage_result.verification_passed:
            soar_auto_action = execute_soar_action(
                action="send_webhook",
                alert_id=alert.alert_id,
                sip=extract_source_ip(alert.raw_payload),
                title=alert.display_title or alert.title,
                verdict=triage_result.verdict,
                details=triage_result.explanation,
                triggered_by="auto_ingest",
                stage1_score=triage_result.stage1_score,
                confidence=triage_result.confidence,
                threat_intel=triage_result.threat_intel,
            )

    return {
        "status": "ingested",
        "alert": alert.model_dump(),
        "triage": triage_result.model_dump() if triage_result else None,
        "soar_auto_action": soar_auto_action,
    }


@app.post("/api/soar/execute")
def soar_execute(req: SOARExecuteRequest) -> dict[str, Any]:
    """Execute a manual SOAR action (block_ip, send_webhook, escalate_ticket)."""
    entry = execute_soar_action(
        action=req.action,
        alert_id=req.alert_id,
        sip=req.sip,
        title=req.title,
        verdict=req.verdict,
        details=req.details,
        triggered_by="analyst_ui",
        stage1_score=req.stage1_score,
        confidence=req.confidence,
        threat_intel=req.threat_intel,
    )
    return {"status": "ok", "audit_entry": entry}


@app.get("/api/soar/logs")
def soar_logs(limit: int = Query(default=25, ge=1, le=100)) -> dict[str, Any]:
    """Return recent SOAR audit log entries and active IP blocklist."""
    return {
        "logs": get_audit_logs(limit=limit),
        "blocklist": get_blocklist(),
    }
