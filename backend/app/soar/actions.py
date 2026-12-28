"""SOAR response engine: block_ip, send_webhook (with Discord embeds), escalate_ticket."""

from __future__ import annotations

import json
import os
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Literal

import httpx
from dotenv import load_dotenv

from app.db import (
    get_policies,
    init_db,
    insert_soar_audit_log,
    list_blocklist,
    list_soar_audit_logs,
    upsert_blocklist_ip,
)

SOAR_DIR = Path(__file__).resolve().parent
BACKEND_ENV_PATH = SOAR_DIR.parent.parent / ".env"
BLOCKLIST_PATH = SOAR_DIR / "blocklist.json"
AUDIT_LOG_PATH = SOAR_DIR / "audit_log.json"

load_dotenv(dotenv_path=BACKEND_ENV_PATH)

SOARActionType = Literal["block_ip", "send_webhook", "escalate_ticket"]


def _read_json_list(path: Path) -> list[Any]:
    if not path.exists():
        return []
    try:
        with path.open("r", encoding="utf-8") as f:
            data = json.load(f)
        return data if isinstance(data, list) else []
    except Exception:
        return []


def _write_json_list(path: Path, items: list[Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8") as f:
        json.dump(items, f, indent=2)


def _append_audit_entry(entry: dict[str, Any]) -> dict[str, Any]:
    init_db()
    insert_soar_audit_log(entry)
    logs = _read_json_list(AUDIT_LOG_PATH)
    logs.insert(0, entry)
    _write_json_list(AUDIT_LOG_PATH, logs[:100])
    return entry


def get_audit_logs(limit: int = 25) -> list[dict[str, Any]]:
    """Return recent SOAR audit log entries (newest first)."""
    init_db()
    db_logs = list_soar_audit_logs(limit=limit)
    if db_logs:
        return db_logs
    return _read_json_list(AUDIT_LOG_PATH)[:limit]


def get_blocklist() -> list[dict[str, Any]]:
    """Return currently blocked IPs."""
    init_db()
    db_list = list_blocklist()
    if db_list:
        return db_list
    return _read_json_list(BLOCKLIST_PATH)


def _is_discord_webhook(url: str) -> bool:
    lower = url.lower()
    return "discord.com/api/webhooks/" in lower or "discordapp.com/api/webhooks/" in lower


def _build_discord_payload(
    *,
    alert_id: str,
    title: str,
    verdict: str,
    sip: str,
    stage1_score: float | None,
    confidence: float | None,
    threat_intel: dict[str, Any] | None,
    triggered_by: str,
    details: str | None,
) -> dict[str, Any]:
    """Build a color-coded Discord embed card for SOC notifications."""
    if verdict == "true_positive":
        color = 0xEF4444  # Red
    elif verdict in ("human_escalation", "needs_human_review"):
        color = 0xF59E0B  # Amber
    else:
        color = 0x38BDF8  # Blue

    score_parts: list[str] = []
    if stage1_score is not None:
        score_parts.append(f"Stage 1: {stage1_score:.1%}")
    if confidence is not None:
        score_parts.append(f"Conf: {confidence:.0%}")
    score_text = " | ".join(score_parts) or "N/A"

    intel_text = "N/A"
    if threat_intel:
        abuse_score = threat_intel.get("abuse_confidence_score", 0)
        intel_source = threat_intel.get("source", "local_intel")
        summary = str(threat_intel.get("summary") or "").strip()
        intel_text = f"Score {abuse_score}/100 ({intel_source})"
        if summary:
            intel_text = f"{intel_text}\n{summary[:180]}"

    trigger_label = (
        "Auto-triggered on verified True Positive (LIVE ingest)"
        if triggered_by == "auto_ingest"
        else f"Triggered manually ({triggered_by})"
    )

    fields = [
        {"name": "Alert ID", "value": f"`{alert_id}`", "inline": True},
        {"name": "Verdict", "value": f"`{verdict.upper()}`", "inline": True},
        {"name": "Scores", "value": score_text, "inline": True},
        {"name": "Source IP", "value": f"`{sip}`", "inline": True},
        {"name": "Threat Intel", "value": intel_text, "inline": False},
        {"name": "Trigger", "value": trigger_label, "inline": False},
    ]

    embed: dict[str, Any] = {
        "title": title[:256],
        "description": (details or "Evidence-grounded 3-stage SOC alert triage.")[:400],
        "color": color,
        "fields": fields,
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "footer": {"text": "SecAlertBench 3-Stage SOC Triage"},
    }

    return {
        "content": f"SOC Alert `{alert_id}` — **{verdict.upper()}**: {title}",
        "embeds": [embed],
    }


def execute_soar_action(
    action: SOARActionType,
    alert_id: str,
    sip: str | None = None,
    title: str | None = None,
    verdict: str | None = None,
    details: str | None = None,
    triggered_by: str = "analyst",
    stage1_score: float | None = None,
    confidence: float | None = None,
    threat_intel: dict[str, Any] | None = None,
    force_dry_run: bool = False,
) -> dict[str, Any]:
    """Execute a SOAR response action and record it in audit_log.json."""
    now = datetime.now(timezone.utc).isoformat()
    display_name = title or alert_id

    if action == "block_ip":
        init_db()
        target_ip = (sip or "").strip() or "unknown"
        already_blocked = False
        if target_ip != "unknown":
            newly_inserted = upsert_blocklist_ip(
                target_ip, alert_id, now, f"DENY_INBOUND_{target_ip}"
            )
            already_blocked = not newly_inserted
            blocklist = _read_json_list(BLOCKLIST_PATH)
            if not any(item.get("ip") == target_ip for item in blocklist):
                blocklist.insert(
                    0,
                    {
                        "ip": target_ip,
                        "alert_id": alert_id,
                        "blocked_at": now,
                        "rule": f"DENY_INBOUND_{target_ip}",
                    },
                )
                _write_json_list(BLOCKLIST_PATH, blocklist)

        status = "already_blocked" if already_blocked else "executed"
        message = (
            f"Firewall rule DENY_INBOUND_{target_ip} active in blocklist.json."
            if target_ip != "unknown"
            else "No source IP provided; recorded dry-run block_ip audit."
        )
        return _append_audit_entry(
            {
                "timestamp": now,
                "action": "block_ip",
                "status": status,
                "alert_id": alert_id,
                "target": target_ip,
                "triggered_by": triggered_by,
                "message": message,
            }
        )

    if action == "send_webhook":
        init_db()
        policies = get_policies()
        soar_mode = policies.get("soar_mode", "active")
        load_dotenv(dotenv_path=BACKEND_ENV_PATH)
        webhook_url = os.getenv("SOAR_WEBHOOK_URL", "").strip()
        verdict_label = verdict or "triaged"
        sip_label = sip or "N/A"
        plain_summary = f"[SOC Alert] {alert_id} | {verdict_label} | {display_name} (sip={sip_label})"

        if soar_mode == "dry_run" or force_dry_run:
            return _append_audit_entry(
                {
                    "timestamp": now,
                    "action": "send_webhook",
                    "status": "dry_run_demo" if force_dry_run else "dry_run_policy",
                    "alert_id": alert_id,
                    "target": "demo_dry_run" if force_dry_run else "policy_dry_run",
                    "triggered_by": triggered_by,
                    "message": f"Dry-run webhook logged locally (Discord skipped): {plain_summary}",
                }
            )

        if webhook_url and _is_discord_webhook(webhook_url):
            payload: dict[str, Any] = _build_discord_payload(
                alert_id=alert_id,
                title=display_name,
                verdict=verdict_label,
                sip=sip_label,
                stage1_score=stage1_score,
                confidence=confidence,
                threat_intel=threat_intel,
                triggered_by=triggered_by,
                details=details,
            )
        else:
            payload = {
                "content": plain_summary,
                "alert_id": alert_id,
                "title": display_name,
                "verdict": verdict_label,
                "sip": sip_label,
                "stage1_score": stage1_score,
                "confidence": confidence,
                "threat_intel": threat_intel,
                "triggered_by": triggered_by,
                "details": details,
            }

        if webhook_url:
            try:
                with httpx.Client(timeout=4.0) as client:
                    resp = client.post(webhook_url, json=payload)
                    resp.raise_for_status()
                return _append_audit_entry(
                    {
                        "timestamp": now,
                        "action": "send_webhook",
                        "status": "sent",
                        "alert_id": alert_id,
                        "target": "discord_webhook" if _is_discord_webhook(webhook_url) else "SOAR_WEBHOOK_URL",
                        "triggered_by": triggered_by,
                        "message": f"Webhook delivered (HTTP {resp.status_code}).",
                    }
                )
            except Exception as exc:
                return _append_audit_entry(
                    {
                        "timestamp": now,
                        "action": "send_webhook",
                        "status": "error_dry_run",
                        "alert_id": alert_id,
                        "target": "SOAR_WEBHOOK_URL",
                        "triggered_by": triggered_by,
                        "message": f"Webhook failed ({exc}); logged payload locally.",
                    }
                )

        return _append_audit_entry(
            {
                "timestamp": now,
                "action": "send_webhook",
                "status": "dry_run",
                "alert_id": alert_id,
                "target": "dry_run_console",
                "triggered_by": triggered_by,
                "message": f"Dry-run webhook logged (SOAR_WEBHOOK_URL not set): {plain_summary}",
            }
        )

    # escalate_ticket
    ticket_id = f"INC-{alert_id}"
    return _append_audit_entry(
        {
            "timestamp": now,
            "action": "escalate_ticket",
            "status": "ticket_created",
            "alert_id": alert_id,
            "target": ticket_id,
            "triggered_by": triggered_by,
            "message": f"Created SOC incident ticket {ticket_id} for '{display_name}' (verdict={verdict or 'pending'}).",
        }
    )
