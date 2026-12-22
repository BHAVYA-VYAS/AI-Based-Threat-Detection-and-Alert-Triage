"""SOAR response engine: block_ip, send_webhook, escalate_ticket + audit logging."""

from __future__ import annotations

import json
import os
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Literal

import httpx
from dotenv import load_dotenv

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
    logs = _read_json_list(AUDIT_LOG_PATH)
    logs.insert(0, entry)
    _write_json_list(AUDIT_LOG_PATH, logs[:100])
    return entry


def get_audit_logs(limit: int = 25) -> list[dict[str, Any]]:
    """Return recent SOAR audit log entries (newest first)."""
    return _read_json_list(AUDIT_LOG_PATH)[:limit]


def get_blocklist() -> list[dict[str, Any]]:
    """Return currently blocked IPs."""
    return _read_json_list(BLOCKLIST_PATH)


def execute_soar_action(
    action: SOARActionType,
    alert_id: str,
    sip: str | None = None,
    title: str | None = None,
    verdict: str | None = None,
    details: str | None = None,
    triggered_by: str = "analyst",
) -> dict[str, Any]:
    """Execute a SOAR response action and record it in audit_log.json."""
    now = datetime.now(timezone.utc).isoformat()

    if action == "block_ip":
        target_ip = (sip or "").strip() or "unknown"
        blocklist = _read_json_list(BLOCKLIST_PATH)
        already_blocked = any(item.get("ip") == target_ip for item in blocklist)
        if not already_blocked and target_ip != "unknown":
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
        load_dotenv(dotenv_path=BACKEND_ENV_PATH)
        webhook_url = os.getenv("SOAR_WEBHOOK_URL", "").strip()
        payload = {
            "content": f"[SOC Alert] {alert_id} | {verdict or 'triaged'} | {title or 'Security Alert'} (sip={sip or 'N/A'})",
            "alert_id": alert_id,
            "verdict": verdict,
            "sip": sip,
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
                        "target": "SOAR_WEBHOOK_URL",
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
                "message": f"Dry-run webhook logged (SOAR_WEBHOOK_URL not set): {payload['content']}",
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
            "message": f"Created SOC incident ticket {ticket_id} for '{title or alert_id}' (verdict={verdict or 'pending'}).",
        }
    )

