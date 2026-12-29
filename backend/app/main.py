"""FastAPI entrypoint for the AI-Based Threat Detection & Alert Triage API."""

from __future__ import annotations

import hmac
import ipaddress
import json
import logging
import os
import re
import threading
import time
from collections import Counter
from contextlib import asynccontextmanager
from datetime import datetime, timezone
from functools import lru_cache
from pathlib import Path
from typing import Any, Literal
from urllib.parse import unquote_plus

from dotenv import load_dotenv
from fastapi import Body, FastAPI, Header, HTTPException, Query
from fastapi.middleware.cors import CORSMiddleware

from app.db import (
    add_context_rule,
    add_copilot_message,
    archive_investigation_snapshot,
    count_live_alerts,
    delete_context_rule,
    get_alert_reviews_map,
    get_investigation_run_counts,
    get_policies,
    init_db,
    list_context_rules,
    list_copilot_messages,
    list_investigation_snapshots,
    list_live_alerts,
    next_live_sequence,
    save_live_alert,
    toggle_context_rule,
    update_alert_review,
    update_live_alert_intel_proof,
    update_live_alert_triage,
    update_policies,
)
from app.demo import demo_runner
from app.enrichment.threat_intel import enrich_ip, extract_source_ip
from app.llm.analyst import analyze_alert
from app.llm.copilot import ask_alert_copilot
from app.ml.classifier import (
    is_model_available,
    load_benchmark_results,
    load_metrics,
    predict_alert,
)
from app.schemas import (
    AlertInput,
    AlertReviewUpdate,
    AutoIngestStartRequest,
    ContextRuleCreate,
    ContextRuleToggle,
    CopilotAskRequest,
    DemoStartRequest,
    FreeCheckRequest,
    PhishingEscalateRequest,
    PoliciesUpdate,
    ReinvestigateRequest,
    SOARExecuteRequest,
    StageTimings,
    TriageResponse,
)
from app.soar.actions import execute_soar_action, get_audit_logs, get_blocklist
from app.services.auto_ingest import auto_ingest_scheduler
from app.utils.labels import get_english_display_title
from app.utils.mitre import map_mitre_from_record, map_mitre_techniques
from app.verifier.evidence_verifier import verify_and_gate

BACKEND_ENV_PATH = Path(__file__).resolve().parent.parent / ".env"
load_dotenv(dotenv_path=BACKEND_ENV_PATH)

logger = logging.getLogger("secalertbench.api")
if not os.getenv("INGEST_API_KEY", "").strip():
    logger.warning(
        "INGEST_API_KEY is not set; POST /api/ingest is running without authentication (local dev mode)."
    )

init_db()

REPO_ROOT = Path(__file__).resolve().parent.parent.parent
DATASET_PATH = (
    REPO_ROOT
    / "data"
    / "SecAlertBench"
    / "0x02. Processed SecAlertBench Dataset"
    / "secalertbench.json"
)

SEVERITY_RANK: dict[str, int] = {
    "low": 1,
    "medium": 2,
    "high": 3,
    "critical": 4,
}

FALLBACK_MOCK_ALERTS: list[AlertInput] = [
    AlertInput(
        alert_id="SEC-MOCK-0001",
        title="Encoded PowerShell Execution via Parent Office Process",
        display_title="Encoded PowerShell Execution via Parent Office Process",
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


def _extract_passive_confidence(record: dict[str, Any]) -> int | None:
    if record.get("confidence") is not None:
        try:
            return int(record["confidence"])
        except (TypeError, ValueError):
            pass
    req_body = str(record.get("req_body") or "").strip()
    if req_body.startswith("{"):
        try:
            meta = json.loads(req_body)
            if isinstance(meta, dict) and meta.get("confidence") is not None:
                return int(meta["confidence"])
        except (ValueError, TypeError):
            pass
    return None


def _infer_severity(record: dict[str, Any]) -> Literal["low", "medium", "high", "critical"]:
    """Map SecAlertBench kill chain / attack metadata or passive IOC confidence to severity."""
    proto = str(record.get("proto", "")).lower()
    attack_type = str(record.get("attack_type", "")).lower()

    if proto == "threat-feed":
        conf = _extract_passive_confidence(record)
        if conf is not None:
            if conf >= 90:
                return "high"
            if conf >= 70:
                return "medium"
            return "low"
        if "high-confidence" in attack_type or "c2" in attack_type:
            return "high"
        return "medium" if attack_type else "low"

    kill_chain = str(record.get("kill_chain_all", "")).lower()
    if (
        "漏洞利用" in kill_chain
        or "代码执行" in attack_type
        or "code execution" in attack_type
        or "command execution" in attack_type
        or "rce" in attack_type
    ):
        return "critical"
    if (
        "入侵" in kill_chain
        or "sql" in attack_type
        or "xss" in attack_type
        or "directory traversal" in attack_type
    ):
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
    is_demo: bool = False,
    demo_run_id: str | None = None,
    review_meta: dict[str, Any] | None = None,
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
    mitre = map_mitre_from_record(record, display_title=display_title)

    return AlertInput(
        alert_id=alert_id_override or f"SAB-{idx + 1:04d}",
        title=title[:140],
        display_title=display_title,
        severity=_infer_severity(record),
        source=source,
        timestamp=datetime.now(timezone.utc).isoformat() if is_live else None,
        is_live=is_live,
        is_demo=is_demo,
        demo_run_id=demo_run_id,
        review_status=(review_meta or {}).get("review_status", "open"),
        analyst_feedback=(review_meta or {}).get("analyst_feedback"),
        reviewed_at=(review_meta or {}).get("reviewed_at"),
        mitre_techniques=mitre,
        raw_payload=payload,
    )


def _live_row_to_alert_input(row: dict[str, Any]) -> AlertInput:
    display_title = row.get("display_title") or row["title"]
    mitre = map_mitre_from_record(row["raw_payload"], display_title=display_title)
    triage_intel = (row.get("triage") or {}).get("threat_intel") or {}
    cc = row.get("country_code") or triage_intel.get("country_code")
    if not cc and triage_intel:
        cc, _ = _extract_country_and_isp(triage_intel)

    feed_name = row.get("intel_feed_name") or row["raw_payload"].get("intel_feed_name")
    feed_url = row.get("intel_feed_url") or row["raw_payload"].get("intel_feed_url")
    fetched_at = row.get("intel_fetched_at") or triage_intel.get("intel_fetched_at")
    raw_intel = row.get("raw_intel_json") or triage_intel.get("raw_intel_json")

    provenance = {
        "country_code": cc,
        "isp": row.get("isp") or triage_intel.get("isp"),
        "domain": row.get("domain") or triage_intel.get("domain"),
        "usage_type": row.get("usage_type") or triage_intel.get("usage_type"),
        "total_reports": (
            row.get("total_reports")
            if row.get("total_reports") is not None
            else triage_intel.get("total_reports")
        ),
        "last_reported_at": row.get("last_reported_at") or triage_intel.get("last_reported_at"),
        "intel_feed_name": feed_name,
        "intel_feed_url": feed_url,
        "intel_fetched_at": fetched_at,
        "raw_intel_json": raw_intel,
    }

    return AlertInput(
        alert_id=row["alert_id"],
        title=row["title"],
        display_title=row.get("display_title"),
        severity=row["severity"],
        source=row["source"],
        timestamp=row["timestamp"],
        is_live=True,
        is_demo=bool(row.get("is_demo")),
        demo_run_id=row.get("demo_run_id"),
        review_status=row.get("review_status", "open"),
        analyst_feedback=row.get("analyst_feedback"),
        reviewed_at=row.get("reviewed_at"),
        mitre_techniques=mitre,
        country_code=cc,
        provenance=provenance,
        raw_payload=row["raw_payload"],
    )


@asynccontextmanager
async def lifespan(_app: FastAPI):
    yield
    await auto_ingest_scheduler.shutdown()


app = FastAPI(
    title="SecAlertBench Triage API",
    version="0.5.0",
    description="Evidence-grounded 3-stage threat detection, correlation, enrichment, and SOAR service.",
    lifespan=lifespan,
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
        "live_alerts_count": count_live_alerts(),
    }


@app.get("/api/alerts", response_model=list[AlertInput])
def get_alerts(
    limit: int = Query(default=20, ge=1, le=200),
    sample_limit: int | None = Query(default=None, ge=1, le=200),
) -> list[AlertInput]:
    """Return persisted live/demo alerts (newest first) followed by SecAlertBench alerts.

    When `sample_limit` is provided, returns all persisted live/demo alerts (up to 200)
    plus `sample_limit` benchmark sample alerts so the queue total reflects `samples + live`.
    """
    if sample_limit is not None:
        live_rows = list_live_alerts(limit=200)
        run_counts = get_investigation_run_counts()
        combined: list[AlertInput] = [_live_row_to_alert_input(row) for row in live_rows]
        reviews_map = get_alert_reviews_map()
        records = _load_secalertbench_records()
        if not records:
            combined.extend(FALLBACK_MOCK_ALERTS[:sample_limit])
        else:
            for idx, rec in enumerate(records[:sample_limit]):
                alert_id = f"SAB-{idx + 1:04d}"
                combined.append(
                    _record_to_alert_input(idx, rec, review_meta=reviews_map.get(alert_id))
                )
        for item in combined:
            item.investigation_run_count = run_counts.get(item.alert_id, 0)
        return combined

    live_rows = list_live_alerts(limit=limit)
    run_counts = get_investigation_run_counts()
    combined = [_live_row_to_alert_input(row) for row in live_rows]
    remaining = limit - len(combined)
    if remaining <= 0:
        for item in combined:
            item.investigation_run_count = run_counts.get(item.alert_id, 0)
        return combined

    reviews_map = get_alert_reviews_map()
    records = _load_secalertbench_records()
    if not records:
        combined.extend(FALLBACK_MOCK_ALERTS[:remaining])
        for item in combined:
            item.investigation_run_count = run_counts.get(item.alert_id, 0)
        return combined

    for idx, rec in enumerate(records[:remaining]):
        alert_id = f"SAB-{idx + 1:04d}"
        combined.append(
            _record_to_alert_input(idx, rec, review_meta=reviews_map.get(alert_id))
        )
    for item in combined:
        item.investigation_run_count = run_counts.get(item.alert_id, 0)
    return combined


def _find_alert_dict_by_id(alert_id: str) -> dict[str, Any] | None:
    for row in list_live_alerts(limit=200):
        if row["alert_id"] == alert_id:
            return _live_row_to_alert_input(row).model_dump()
    if alert_id.startswith("SAB-"):
        try:
            idx = int(alert_id.split("-")[1]) - 1
            records = _load_secalertbench_records()
            if 0 <= idx < len(records):
                reviews_map = get_alert_reviews_map()
                return _record_to_alert_input(
                    idx, records[idx], review_meta=reviews_map.get(alert_id)
                ).model_dump()
        except (IndexError, ValueError):
            pass
    return None


@app.patch("/api/alerts/{alert_id}/review")
@app.patch("/api/alerts/{alert_id}/status")
def review_alert(alert_id: str, body: AlertReviewUpdate) -> dict[str, Any]:
    """Update analyst case lifecycle status and/or TP/FP feedback in SQLite."""
    updated = update_alert_review(
        alert_id,
        review_status=body.review_status,
        analyst_feedback=body.analyst_feedback,
    )
    if body.review_status in {"investigated", "resolved", "false_positive", "contained"}:
        archive_investigation_snapshot(
            alert_id,
            status_outcome=body.review_status,
            archive_reason="marked_investigated",
            analyst_note=body.analyst_note,
            fallback_alert=_find_alert_dict_by_id(alert_id),
        )
    run_counts = get_investigation_run_counts()
    return {
        "status": "ok",
        **updated,
        "investigation_run_count": run_counts.get(alert_id, 0),
    }


@app.get("/api/alerts/{alert_id}/investigations")
def get_alert_investigations(alert_id: str) -> dict[str, Any]:
    """Return all archived investigation snapshots for an alert (newest first)."""
    snapshots = list_investigation_snapshots(alert_id)
    return {
        "alert_id": alert_id,
        "run_count": len(snapshots),
        "snapshots": snapshots,
    }


@app.post("/api/alerts/{alert_id}/reinvestigate")
def reinvestigate_alert_endpoint(
    alert_id: str,
    body: ReinvestigateRequest | None = Body(default=None),
) -> dict[str, Any]:
    """Archive current investigation snapshot and reopen alert to Active Queue for fresh triage."""
    existing = _find_alert_dict_by_id(alert_id)
    if existing is None:
        raise HTTPException(status_code=404, detail=f"Alert {alert_id} not found.")

    current_status = str(existing.get("review_status") or "open")
    archived = archive_investigation_snapshot(
        alert_id,
        status_outcome=current_status,
        archive_reason="before_reinvestigate",
        analyst_note=body.analyst_note if body else None,
        fallback_alert=existing,
    )
    reopened = update_alert_review(alert_id, review_status="open", analyst_feedback=None)
    snapshots = list_investigation_snapshots(alert_id)
    return {
        "status": "reopened_for_reinvestigation",
        "alert_id": alert_id,
        "review_status": reopened["review_status"],
        "reviewed_at": reopened["reviewed_at"],
        "archived_snapshot_count": len(snapshots),
        "latest_run_number": archived["run_number"] if archived else len(snapshots),
    }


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


def _parse_iso(ts: str | None) -> datetime | None:
    if not ts:
        return None
    try:
        dt = datetime.fromisoformat(ts.replace("Z", "+00:00"))
        return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
    except ValueError:
        return None


def _build_correlated_incidents(window_minutes: int = 60) -> list[dict[str, Any]]:
    """Correlate persisted live alerts sharing the same source IP within window_minutes."""
    live_rows = list_live_alerts(limit=200)
    if not live_rows:
        return []

    # Sort ascending by timestamp for chronological window grouping
    sorted_rows = sorted(
        live_rows,
        key=lambda r: _parse_iso(r.get("timestamp")) or datetime.min.replace(tzinfo=timezone.utc),
    )

    clusters: list[list[dict[str, Any]]] = []
    for row in sorted_rows:
        sip = extract_source_ip(row["raw_payload"]) or "unknown"
        ts = _parse_iso(row.get("timestamp")) or datetime.now(timezone.utc)

        placed = False
        for cluster in reversed(clusters):
            c_sip = extract_source_ip(cluster[-1]["raw_payload"]) or "unknown"
            c_last_ts = _parse_iso(cluster[-1].get("timestamp")) or ts
            if c_sip == sip and (ts - c_last_ts).total_seconds() <= window_minutes * 60:
                cluster.append(row)
                placed = True
                break
        if not placed:
            clusters.append([row])

    # Newest incidents first; skip isolated 1-event passive threat-feed IOCs to avoid noise
    clusters.reverse()
    filtered_clusters = [
        c
        for c in clusters
        if not (
            len(c) == 1
            and str((c[0].get("raw_payload") or {}).get("proto", "")).lower()
            == "threat-feed"
        )
    ]

    incidents: list[dict[str, Any]] = []
    for idx, cluster in enumerate(filtered_clusters, start=1):
        sip = extract_source_ip(cluster[0]["raw_payload"]) or "unknown"
        max_sev = max(
            (r["severity"] for r in cluster),
            key=lambda s: SEVERITY_RANK.get(s, 0),
        )
        rules: list[str] = []
        uris: list[str] = []
        verdicts: list[str] = []
        statuses: list[str] = []
        mitre_list: list[dict[str, str]] = []
        seen_mitre: set[str] = set()
        for r in cluster:
            label = r.get("display_title") or r["title"]
            if label not in rules:
                rules.append(label)
            uri = str(r["raw_payload"].get("uri") or "").strip()
            if uri and uri not in uris:
                uris.append(uri)
            for m in map_mitre_from_record(r["raw_payload"], display_title=label):
                if m["technique_id"] not in seen_mitre:
                    seen_mitre.add(m["technique_id"])
                    mitre_list.append(m)
            triage = r.get("triage") or {}
            if triage.get("verdict"):
                verdicts.append(triage["verdict"])
            statuses.append(r.get("review_status", "open"))

        if "true_positive" in verdicts:
            combined_verdict = "true_positive"
        elif "human_escalation" in verdicts or "needs_human_review" in verdicts:
            combined_verdict = "human_escalation"
        elif "false_positive" in verdicts:
            combined_verdict = "false_positive"
        else:
            combined_verdict = "pending"

        inc_status = (
            "open"
            if any(s in ("open", "investigating") for s in statuses)
            else statuses[0]
        )

        incidents.append(
            {
                "incident_id": f"INC-{idx:04d}",
                "sip": sip,
                "severity": max_sev,
                "attack_stages": rules,
                "targeted_uris": uris,
                "mitre_techniques": mitre_list,
                "alert_count": len(cluster),
                "first_seen": cluster[0]["timestamp"],
                "last_seen": cluster[-1]["timestamp"],
                "combined_verdict": combined_verdict,
                "status": inc_status,
                "is_demo": any(bool(r.get("is_demo")) for r in cluster),
                "alerts": [_live_row_to_alert_input(r).model_dump() for r in reversed(cluster)],
            }
        )
    return incidents


@app.get("/api/incidents")
def get_incidents(window_minutes: int = Query(default=60, ge=1, le=1440)) -> list[dict[str, Any]]:
    """Return correlated security incidents grouped by source IP within window_minutes."""
    return _build_correlated_incidents(window_minutes=window_minutes)


@app.get("/api/ops/kpis")
def get_ops_kpis() -> dict[str, Any]:
    """Return live operational SOC KPIs: Avg MTTC, Open Incidents, Auto-Triaged %."""
    live_rows = list_live_alerts(limit=200)
    incidents = _build_correlated_incidents(window_minutes=60)
    open_incidents = sum(1 for inc in incidents if inc["status"] == "open")

    mttc_samples: list[float] = []
    auto_triaged = 0
    triaged_total = 0

    for row in live_rows:
        triage = row.get("triage")
        if triage:
            triaged_total += 1
            if triage.get("verdict") in ("true_positive", "false_positive"):
                auto_triaged += 1

        created = _parse_iso(row.get("timestamp") or row.get("created_at"))
        reviewed = _parse_iso(row.get("reviewed_at"))
        if created and reviewed and reviewed >= created:
            mttc_samples.append((reviewed - created).total_seconds())

    avg_mttc = round(sum(mttc_samples) / len(mttc_samples), 1) if mttc_samples else None
    auto_pct = round((auto_triaged / triaged_total) * 100.0, 1) if triaged_total > 0 else None

    return {
        "total_live_alerts": len(live_rows),
        "open_incidents": open_incidents,
        "total_incidents": len(incidents),
        "avg_mttc_seconds": avg_mttc,
        "auto_triaged_pct": auto_pct,
    }


@app.post("/api/triage", response_model=TriageResponse)
def triage_alert(alert: AlertInput) -> TriageResponse:
    """Run full 3-stage pipeline with Threat Intel enrichment and per-stage timings."""
    t_total_start = time.perf_counter()

    t0 = time.perf_counter()
    threat_intel = enrich_ip(alert.raw_payload)
    intel_ms = round((time.perf_counter() - t0) * 1000.0, 1)

    t1 = time.perf_counter()
    model_ready = is_model_available()
    if model_ready:
        stage1 = predict_alert(alert.raw_payload)
        stage1_score = float(stage1["stage1_score"])
        stage1_label = str(stage1["stage1_label"])
    else:
        is_high = alert.severity in ("high", "critical")
        stage1_score = 0.87 if is_high else 0.22
        stage1_label = "true_positive" if is_high else "false_positive"
    stage1_ms = round((time.perf_counter() - t1) * 1000.0, 1)

    t2 = time.perf_counter()
    active_rules = [r["rule_text"] for r in list_context_rules(only_enabled=True)]
    stage2 = analyze_alert(
        alert,
        stage1_score,
        threat_intel=threat_intel,
        context_rules=active_rules,
    )
    llm_ms = round((time.perf_counter() - t2) * 1000.0, 1)

    t3 = time.perf_counter()
    verification_context = {**alert.raw_payload, "threat_intel": threat_intel}
    stage3 = verify_and_gate(
        raw_payload=verification_context,
        citations=stage2.cited_evidence,
        llm_verdict=stage2.verdict,
        llm_confidence=stage2.confidence,
        stage1_score=stage1_score,
    )
    verifier_ms = round((time.perf_counter() - t3) * 1000.0, 1)

    total_ms = round((time.perf_counter() - t_total_start) * 1000.0, 1)

    if not model_ready:
        pipeline_mode = "mock_stage1_fallback"
    elif stage2.used_fallback:
        pipeline_mode = "stage1_fallback"
    else:
        pipeline_mode = "full_3_stage"

    timings = StageTimings(
        stage1_ms=stage1_ms,
        intel_ms=intel_ms,
        llm_ms=llm_ms,
        verifier_ms=verifier_ms,
        soar_ms=0.0,
        total_ms=total_ms,
    )

    resp = TriageResponse(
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
        stage_timings=timings,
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

    if alert.is_live:
        update_live_alert_triage(alert.alert_id, resp.model_dump())
        update_live_alert_intel_proof(alert.alert_id, threat_intel)

    return resp


def _ingest_internal(
    *,
    body: dict[str, Any],
    auto_triage: bool = True,
    is_demo: bool = False,
    demo_run_id: str | None = None,
    force_dry_run: bool = False,
) -> dict[str, Any]:
    if "payload" in body and isinstance(body["payload"], dict):
        raw_record = body["payload"]
        if "auto_triage" in body:
            auto_triage = bool(body["auto_triage"])
    else:
        raw_record = body

    seq_num = next_live_sequence()
    alert_id = f"LIVE-{seq_num:04d}"
    alert = _record_to_alert_input(
        seq_num - 1,
        raw_record,
        alert_id_override=alert_id,
        is_live=True,
        is_demo=is_demo,
        demo_run_id=demo_run_id,
    )

    save_live_alert(
        alert_id=alert.alert_id,
        seq_num=seq_num,
        title=alert.title,
        display_title=alert.display_title,
        severity=alert.severity,
        source=alert.source,
        timestamp=alert.timestamp or datetime.now(timezone.utc).isoformat(),
        raw_payload=alert.raw_payload,
        is_demo=is_demo,
        demo_run_id=demo_run_id,
        intel_feed_name=raw_record.get("intel_feed_name") or raw_record.get("host"),
        intel_feed_url=raw_record.get("intel_feed_url"),
        intel_fetched_at=raw_record.get("intel_fetched_at"),
    )

    triage_result: TriageResponse | None = None
    soar_auto_action: dict[str, Any] | None = None

    if auto_triage:
        triage_result = triage_alert(alert)
        policies = get_policies()
        threshold = policies.get("auto_notify_threshold", "true_positive_only")
        should_notify = (
            triage_result.verdict == "true_positive" and triage_result.verification_passed
        ) or (
            threshold == "true_positive_and_escalation"
            and triage_result.verdict == "human_escalation"
        )
        if should_notify:
            t_soar = time.perf_counter()
            soar_auto_action = execute_soar_action(
                action="send_webhook",
                alert_id=alert.alert_id,
                sip=extract_source_ip(alert.raw_payload),
                title=alert.display_title or alert.title,
                verdict=triage_result.verdict,
                details=triage_result.explanation,
                triggered_by="demo_runner" if is_demo else "auto_ingest",
                stage1_score=triage_result.stage1_score,
                confidence=triage_result.confidence,
                threat_intel=triage_result.threat_intel,
                force_dry_run=force_dry_run,
            )
            soar_ms = round((time.perf_counter() - t_soar) * 1000.0, 1)
            if triage_result.stage_timings:
                triage_result.stage_timings.soar_ms = soar_ms
                triage_result.stage_timings.total_ms = round(
                    triage_result.stage_timings.total_ms + soar_ms, 1
                )
            update_live_alert_triage(alert.alert_id, triage_result.model_dump())

    return {
        "status": "ingested",
        "alert": alert.model_dump(),
        "triage": triage_result.model_dump() if triage_result else None,
        "soar_auto_action": soar_auto_action,
    }


@app.post("/api/ingest")
def ingest_alert(
    body: dict[str, Any] = Body(...),
    auto_triage: bool = Query(default=True),
    x_api_key: str | None = Header(default=None, alias="X-API-Key"),
) -> dict[str, Any]:
    """Ingest a live alert JSON payload, persist to SQLite, and optionally auto-triage."""
    expected_key = os.getenv("INGEST_API_KEY", "").strip()
    if expected_key:
        if not x_api_key or not hmac.compare_digest(x_api_key, expected_key):
            raise HTTPException(status_code=401, detail="Unauthorized: invalid or missing X-API-Key")

    return _ingest_internal(body=body, auto_triage=auto_triage, is_demo=False)


@app.post("/api/soar/execute")
def soar_execute(req: SOARExecuteRequest) -> dict[str, Any]:
    """Execute a manual SOAR action (block_ip, send_webhook, escalate_ticket)."""
    t0 = time.perf_counter()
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
    duration_ms = round((time.perf_counter() - t0) * 1000.0, 1)
    return {"status": "ok", "audit_entry": entry, "duration_ms": duration_ms}


@app.get("/api/soar/logs")
def soar_logs(limit: int = Query(default=25, ge=1, le=100)) -> dict[str, Any]:
    """Return recent SOAR audit log entries and active IP blocklist."""
    return {
        "logs": get_audit_logs(limit=limit),
        "blocklist": get_blocklist(),
    }


def _find_alert_context(alert_id: str) -> tuple[dict[str, Any] | None, list[dict[str, Any]]]:
    """Locate an alert (LIVE or SAB) and sibling alerts sharing the same source IP."""
    live_rows = list_live_alerts(limit=200)
    target: dict[str, Any] | None = None
    for row in live_rows:
        if row["alert_id"] == alert_id:
            target = row
            break

    if target is None and alert_id.startswith("SAB-"):
        try:
            idx = int(alert_id.split("-")[1]) - 1
            records = _load_secalertbench_records()
            if 0 <= idx < len(records):
                converted = _record_to_alert_input(idx, records[idx]).model_dump()
                target = converted
        except (ValueError, IndexError):
            pass

    if target is None:
        return None, []

    sip = extract_source_ip(target.get("raw_payload") or {})
    siblings = [
        r
        for r in live_rows
        if r["alert_id"] != alert_id and sip and extract_source_ip(r["raw_payload"]) == sip
    ]
    return target, siblings


@app.get("/api/alerts/{alert_id}/ask")
def get_copilot_history(alert_id: str) -> list[dict[str, Any]]:
    """Return persisted Q&A history for an alert."""
    return list_copilot_messages(alert_id)


@app.post("/api/alerts/{alert_id}/ask")
def ask_copilot_endpoint(alert_id: str, body: CopilotAskRequest) -> dict[str, Any]:
    """Ask a follow-up question about an alert and persist Q&A in SQLite."""
    target, siblings = _find_alert_context(alert_id)
    if target is None:
        raise HTTPException(status_code=404, detail=f"Alert {alert_id} not found")

    history = list_copilot_messages(alert_id)
    user_msg = add_copilot_message(alert_id, "user", body.question.strip())

    raw_payload = target.get("raw_payload") or {}
    triage_data = target.get("triage")
    threat_intel = (triage_data or {}).get("threat_intel") or enrich_ip(raw_payload)

    answer = ask_alert_copilot(
        alert_id=alert_id,
        title=target.get("display_title") or target.get("title") or alert_id,
        severity=target.get("severity") or "medium",
        raw_payload=raw_payload,
        question=body.question.strip(),
        triage_data=triage_data,
        threat_intel=threat_intel,
        sibling_alerts=siblings,
        history=history,
    )
    assistant_msg = add_copilot_message(alert_id, "assistant", answer)
    return {"user": user_msg, "assistant": assistant_msg}


@app.get("/api/context-rules")
def get_context_rules() -> list[dict[str, Any]]:
    return list_context_rules(only_enabled=False)


@app.post("/api/context-rules")
def create_context_rule(body: ContextRuleCreate) -> dict[str, Any]:
    return add_context_rule(body.rule_text)


@app.patch("/api/context-rules/{rule_id}")
def patch_context_rule(rule_id: int, body: ContextRuleToggle) -> dict[str, Any]:
    updated = toggle_context_rule(rule_id, body.enabled)
    if updated is None:
        raise HTTPException(status_code=404, detail="Context rule not found")
    return updated


@app.delete("/api/context-rules/{rule_id}")
def remove_context_rule(rule_id: int) -> dict[str, Any]:
    deleted = delete_context_rule(rule_id)
    if not deleted:
        raise HTTPException(status_code=404, detail="Context rule not found")
    return {"status": "deleted", "id": rule_id}


@app.get("/api/policies")
def read_policies() -> dict[str, str]:
    return get_policies()


@app.patch("/api/policies")
def patch_policies(body: PoliciesUpdate) -> dict[str, str]:
    updates = {k: v for k, v in body.model_dump().items() if v is not None}
    return update_policies(updates)


_FREE_CHECK_PATTERNS: tuple[tuple[re.Pattern[str], str, str], ...] = (
    (re.compile(r"\$\{jndi:(?:ldap|ldaps|rmi|dns|iiop|http)://", re.IGNORECASE), "Apache Log4j2 JNDI Probe", "Code Execution"),
    (re.compile(r"(?:union\s+(?:all\s+)?select|'\s*or\s+1\s*=\s*1|\bsleep\s*\(|\binstr\s*\(|--\s*$)", re.IGNORECASE), "SQL Injection Probe", "SQL Injection"),
    (re.compile(r"(?:<script\b|onerror\s*=|onload\s*=|javascript:)", re.IGNORECASE), "Cross-Site Scripting (XSS) Probe", "Cross-Site Scripting (XSS)"),
    (re.compile(r"(?:\.\./|\.\.\\|/etc/passwd|/etc/shadow)", re.IGNORECASE), "Path Traversal / LFI Probe", "Directory Traversal"),
    (re.compile(r"(?:;\s*(?:cat|id|whoami|uname|wget|curl)\b|\|\s*(?:id|cat|sh|bash)\b|\$\([^)]+\)|`[^`]+`)", re.IGNORECASE), "OS Command Injection Probe", "Command Execution"),
    (re.compile(r"(?:/\.env\b|/\.git\b|/wp-login\.php\b|/phpmyadmin\b|/actuator\b|/admin\b)", re.IGNORECASE), "Sensitive File / Admin Probing", "Sensitive File / Info Exposure"),
)


@app.post("/api/free-check")
def free_check(req: FreeCheckRequest) -> dict[str, Any]:
    """Safe, read-only IP & Payload/URL check (no DB writes, no SOAR webhooks)."""
    ip_str = (req.ip or "").strip()
    payload_str = (req.payload_or_url or "").strip()
    if not ip_str and not payload_str:
        raise HTTPException(status_code=400, detail="Provide at least an IP address or a payload/URL.")

    ip_intel = enrich_ip({"sip": ip_str}) if ip_str else None

    probe_match = {
        "rule_name": "Clean / Unclassified Input",
        "attack_type": "",
        "is_suspicious": False,
    }
    stage1_score: float | None = None

    if payload_str:
        decoded = unquote_plus(payload_str)
        for pat, r_name, a_type in _FREE_CHECK_PATTERNS:
            if pat.search(decoded):
                probe_match = {
                    "rule_name": r_name,
                    "attack_type": a_type,
                    "is_suspicious": True,
                }
                break

        if is_model_available():
            s1 = predict_alert(
                {
                    "rule_name": probe_match["rule_name"],
                    "attack_type": probe_match["attack_type"],
                    "uri": payload_str[:500],
                    "req_body": payload_str[:1000],
                    "method": "GET",
                    "proto": "http",
                    "sip": ip_str or "0.0.0.0",
                }
            )
            stage1_score = float(s1["stage1_score"])

    mitre = map_mitre_techniques(
        rule_name=str(probe_match["rule_name"]),
        attack_type=str(probe_match["attack_type"]),
        uri=payload_str,
    )

    abuse_score = int((ip_intel or {}).get("abuse_confidence_score", 0))
    if probe_match["is_suspicious"] or abuse_score >= 70 or (stage1_score is not None and stage1_score >= 0.8):
        risk_level = "high"
    elif abuse_score >= 30 or (stage1_score is not None and stage1_score >= 0.5):
        risk_level = "medium"
    else:
        risk_level = "low"

    return {
        "ip_intel": ip_intel,
        "probe_match": probe_match,
        "stage1_score": stage1_score,
        "mitre_techniques": mitre,
        "risk_level": risk_level,
    }


def _extract_country_and_isp(intel: dict[str, Any]) -> tuple[str | None, str | None]:
    cc = intel.get("country_code")
    isp = intel.get("isp")
    if not cc or not isp:
        summary = str(intel.get("summary") or "")
        match = re.search(r"\(\d+\s+reports,\s*([^,]+),\s*([^)]+)\)", summary)
        if match:
            parsed_cc = match.group(1).strip().upper()
            parsed_isp = match.group(2).strip()
            if not cc and parsed_cc not in ("UNKNOWN", "N/A", ""):
                cc = parsed_cc
            if not isp and parsed_isp not in ("unknown ISP", "N/A", ""):
                isp = parsed_isp
    return (cc if cc and len(str(cc)) == 2 else None), isp


@app.get("/api/threat-intel/summary")
def threat_intel_summary() -> dict[str, Any]:
    """Aggregate Attack Surface & Threat Intel metrics from persisted live alerts."""
    live_rows = list_live_alerts(limit=200)
    blocked_ips = {item["ip"] for item in get_blocklist()}

    ip_map: dict[str, dict[str, Any]] = {}
    uri_counts: Counter[str] = Counter()
    rule_counts: Counter[str] = Counter()
    proto_counts: Counter[str] = Counter()
    country_counts: Counter[str] = Counter()

    for row in live_rows:
        payload = row.get("raw_payload") or {}
        sip = extract_source_ip(payload) or "unknown"
        uri = str(payload.get("uri") or "/").strip()
        rule = str(row.get("display_title") or row.get("title") or "Unknown")
        proto = str(row.get("source") or payload.get("proto") or "HTTP").upper()
        ts = row.get("timestamp") or ""

        uri_counts[uri] += 1
        rule_counts[rule] += 1
        proto_counts[proto] += 1

        if sip not in ip_map:
            triage_intel = (row.get("triage") or {}).get("threat_intel")
            intel = triage_intel or enrich_ip({"sip": sip})
            cc = row.get("country_code") or intel.get("country_code")
            isp = row.get("isp") or intel.get("isp")
            if not cc or not isp:
                parsed_cc, parsed_isp = _extract_country_and_isp(intel)
                cc = cc or parsed_cc
                isp = isp or parsed_isp
            src = intel.get("source", "local_intel")
            if cc and src == "abuseipdb" and not intel.get("is_private"):
                country_counts[cc] += 1
            ip_map[sip] = {
                "ip": sip,
                "abuse_confidence_score": int(intel.get("abuse_confidence_score", 0)),
                "is_private": bool(intel.get("is_private", False)),
                "country_code": cc,
                "isp": isp,
                "domain": row.get("domain") or intel.get("domain"),
                "usage_type": row.get("usage_type") or intel.get("usage_type"),
                "total_reports": (
                    row.get("total_reports")
                    if row.get("total_reports") is not None
                    else intel.get("total_reports")
                ),
                "last_reported_at": row.get("last_reported_at") or intel.get("last_reported_at"),
                "intel_feed_name": row.get("intel_feed_name") or payload.get("intel_feed_name"),
                "intel_feed_url": row.get("intel_feed_url") or payload.get("intel_feed_url"),
                "source": src,
                "summary": intel.get("summary", ""),
                "hit_count": 0,
                "last_seen": ts,
                "blocked": sip in blocked_ips,
            }
        ip_map[sip]["hit_count"] += 1
        if ts > ip_map[sip]["last_seen"]:
            ip_map[sip]["last_seen"] = ts

    source_ips = sorted(
        ip_map.values(),
        key=lambda x: (x["abuse_confidence_score"], x["hit_count"]),
        reverse=True,
    )

    return {
        "total_live_alerts": len(live_rows),
        "unique_ips": len(source_ips),
        "blocked_ips_count": len(blocked_ips),
        "source_ips": source_ips,
        "country_breakdown": [
            {"country_code": c, "count": cnt} for c, cnt in country_counts.most_common(10)
        ],
        "top_uris": [{"uri": u, "count": c} for u, c in uri_counts.most_common(8)],
        "top_rules": [{"rule": r, "count": c} for r, c in rule_counts.most_common(8)],
        "protocols": [{"proto": p, "count": c} for p, c in proto_counts.most_common(6)],
    }


@app.get("/api/demo/scenarios")
def get_demo_scenarios() -> list[dict[str, Any]]:
    """List built-in interactive demo scenarios."""
    return demo_runner.list_scenarios()


@app.post("/api/demo/start")
async def start_demo(req: DemoStartRequest | None = Body(default=None)) -> dict[str, Any]:
    """Start an async interactive demo scenario (single active run)."""
    cfg = req or DemoStartRequest()
    try:
        return await demo_runner.start(
            scenario_id=cfg.scenario_id,
            interval_sec=cfg.interval_sec,
            notify_discord=cfg.notify_discord,
            ingest_fn=_ingest_internal,
            incidents_fn=lambda: _build_correlated_incidents(window_minutes=60),
        )
    except RuntimeError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@app.post("/api/demo/replay")
async def launch_demo_replay(req: DemoStartRequest | None = Body(default=None)) -> dict[str, Any]:
    """Backward-compatible alias for POST /api/demo/start."""
    return await start_demo(req)


@app.get("/api/demo/status")
def get_demo_status() -> dict[str, Any]:
    """Return live progress of the active or most recent demo run."""
    return demo_runner.get_status()


@app.post("/api/demo/stop")
def stop_demo() -> dict[str, Any]:
    """Request graceful stop after the current in-flight demo step."""
    return demo_runner.stop()


@app.delete("/api/demo/reset")
def reset_demo() -> dict[str, Any]:
    """Delete ONLY demo alerts (is_demo = 1) and demo_runs, preserving real data."""
    removed = demo_runner.reset()
    return {"status": "reset", "removed_alerts": removed}


@app.get("/api/auto-ingest/status")
def get_auto_ingest_status() -> dict[str, Any]:
    """Return current status and quota counters for the in-console Auto-Ingest scheduler."""
    return auto_ingest_scheduler.get_status()


@app.post("/api/auto-ingest/start")
async def start_auto_ingest(
    req: AutoIngestStartRequest | None = Body(default=None),
) -> dict[str, Any]:
    """Start the quota-bounded passive threat-feed Auto-Ingest scheduler."""
    cfg = req or AutoIngestStartRequest()
    try:
        return await auto_ingest_scheduler.start(
            interval_seconds=cfg.interval_seconds,
            batch_size=cfg.batch_size,
            max_runs=cfg.max_runs,
            daily_cap=cfg.daily_cap,
            run_immediately=cfg.run_immediately,
            ingest_fn=_ingest_internal,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@app.post("/api/auto-ingest/stop")
async def stop_auto_ingest() -> dict[str, Any]:
    """Stop the Auto-Ingest scheduler cleanly without interrupting in-flight DB writes."""
    return await auto_ingest_scheduler.stop()


@app.post("/api/auto-ingest/run-now")
async def run_auto_ingest_now(
    daily_cap: int | None = Query(default=None, ge=0, le=1000),
) -> dict[str, Any]:
    """Run one guarded global-bundle batch immediately."""
    try:
        return await auto_ingest_scheduler.run_now(
            ingest_fn=_ingest_internal,
            daily_cap=daily_cap,
            update_cap=(daily_cap is not None),
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except RuntimeError as exc:
        msg = str(exc)
        status_code = 429 if "Daily cap" in msg else 409
        raise HTTPException(status_code=status_code, detail=msg) from exc


@app.post("/api/phishing/escalate")
def escalate_phishing_alert(req: PhishingEscalateRequest) -> dict[str, Any]:
    """Save an explicit client-side Phishing Analyser escalation with safe public-IP enrichment."""
    seq_num = next_live_sequence()
    alert_id = f"LIVE-{seq_num:04d}"
    now_iso = datetime.now(timezone.utc).isoformat()

    cleaned_ip = (req.source_ip or "").strip()
    intel_result: dict[str, Any]
    enrichment_status = "skipped_no_ip"

    if cleaned_ip:
        try:
            ip_obj = ipaddress.ip_address(cleaned_ip)
            if ip_obj.is_global:
                try:
                    intel_result = enrich_ip(cleaned_ip)
                    enrichment_status = (
                        "enriched"
                        if intel_result.get("source") == "abuseipdb"
                        else "local_fallback"
                    )
                except Exception as exc:
                    enrichment_status = f"enrichment_error: {type(exc).__name__}"
                    intel_result = {
                        "ip": cleaned_ip,
                        "is_private": False,
                        "abuse_confidence_score": 0,
                        "source": "local_intel",
                        "summary": f"AbuseIPDB enrichment unavailable ({type(exc).__name__}); saved local phishing signals.",
                    }
            else:
                enrichment_status = "skipped_non_global_ip"
                intel_result = {
                    "ip": cleaned_ip,
                    "is_private": True,
                    "abuse_confidence_score": 0,
                    "source": "local_intel",
                    "summary": "Non-global / private / reserved IP; external AbuseIPDB lookup skipped.",
                }
        except ValueError:
            enrichment_status = "skipped_invalid_ip"
            cleaned_ip = ""
            intel_result = {
                "ip": "unknown",
                "is_private": False,
                "abuse_confidence_score": 0,
                "source": "local_intel",
                "summary": "Invalid IP format; external AbuseIPDB lookup skipped.",
            }
    else:
        intel_result = {
            "ip": "unknown",
            "is_private": False,
            "abuse_confidence_score": 0,
            "source": "local_intel",
            "summary": "No public sender IP present in email headers.",
        }

    defanged_urls = [str(u)[:300] for u in req.defanged_urls[:25]]
    findings = [str(f)[:300] for f in req.findings[:20]]
    raw_payload: dict[str, Any] = {
        "proto": "phishing-analyser",
        "submission_type": "manual_phishing",
        "rule_name": f"Phishing Analyser: {req.subject}"[:140],
        "attack_type": "Phishing",
        "sip": cleaned_ip or "0.0.0.0",
        "subject": req.subject,
        "from_email": req.from_email or "",
        "reply_to_email": req.reply_to_email or "",
        "auth": {
            "spf": req.spf or "unknown",
            "dkim": req.dkim or "unknown",
            "dmarc": req.dmarc or "unknown",
        },
        "defanged_urls": defanged_urls,
        "findings": findings,
        "score": req.score,
        "verdict_label": req.verdict,
    }
    if req.sanitized_header_snippet:
        raw_payload["sanitized_header_snippet"] = req.sanitized_header_snippet[:2000]

    display_title = f"[Phishing] {req.subject}"[:140]
    save_live_alert(
        alert_id=alert_id,
        seq_num=seq_num,
        title=display_title,
        display_title=display_title,
        severity=req.severity,
        source="PHISHING-ANALYSER",
        timestamp=now_iso,
        raw_payload=raw_payload,
        is_demo=False,
        intel_feed_name="phishing-analyser",
        intel_feed_url=None,
        intel_fetched_at=now_iso,
    )

    mapped_verdict: Literal["true_positive", "false_positive", "needs_human_review"] = (
        "true_positive"
        if req.verdict == "Likely Phishing"
        else "false_positive"
        if req.verdict == "Likely Benign"
        else "needs_human_review"
    )
    triage_snapshot = {
        "alert_id": alert_id,
        "verdict": mapped_verdict,
        "confidence": round(req.score / 100.0, 2),
        "cited_evidence": [
            {
                "field": "findings",
                "value": f,
                "reason": "Client-side phishing heuristic signal",
                "verified": True,
            }
            for f in findings[:6]
        ],
        "verification_passed": True,
        "verified_count": min(len(findings), 6),
        "explanation": (
            f"Manual Phishing Analyser escalation ({req.verdict}, score {req.score}/100). "
            f"Enrichment status: {enrichment_status}."
        ),
        "stage1_score": round(req.score / 100.0, 2),
        "hallucinated_citations": [],
        "abstention_reason": None,
        "pipeline_mode": "phishing_client_plus_intel",
        "threat_intel": intel_result,
        "stage_metadata": {
            "submission_type": "manual_phishing",
            "enrichment_status": enrichment_status,
        },
    }
    update_live_alert_triage(alert_id, triage_snapshot)
    update_live_alert_intel_proof(alert_id, intel_result)

    policies = get_policies()
    soar_mode = policies.get("soar_mode", "active")
    if mapped_verdict == "true_positive":
        execute_soar_action(
            action="send_webhook",
            alert_id=alert_id,
            sip=cleaned_ip or None,
            title=display_title,
            verdict=mapped_verdict,
            details=triage_snapshot["explanation"],
            triggered_by="phishing_analyser",
            stage1_score=triage_snapshot["stage1_score"],
            confidence=triage_snapshot["confidence"],
            threat_intel=intel_result,
            force_dry_run=(soar_mode == "dry_run"),
        )

    alert_obj = AlertInput(
        alert_id=alert_id,
        title=display_title,
        display_title=display_title,
        severity=req.severity,
        source="PHISHING-ANALYSER",
        timestamp=now_iso,
        is_live=True,
        is_demo=False,
        review_status="open",
        mitre_techniques=req.mitre_techniques[:10],
        country_code=intel_result.get("country_code"),
        provenance={
            "intel_feed_name": "phishing-analyser",
            "intel_fetched_at": now_iso,
            "country_code": intel_result.get("country_code"),
            "isp": intel_result.get("isp"),
            "domain": intel_result.get("domain"),
            "usage_type": intel_result.get("usage_type"),
            "total_reports": intel_result.get("total_reports"),
            "last_reported_at": intel_result.get("last_reported_at"),
            "raw_intel_json": intel_result.get("raw_intel_json"),
        },
        raw_payload=raw_payload,
    )

    return {
        "status": "escalated",
        "alert": alert_obj.model_dump(),
        "enrichment_status": enrichment_status,
        "threat_intel": intel_result,
    }
