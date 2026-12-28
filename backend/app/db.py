"""SQLite persistence layer for live alerts, triage results, intel cache, and SOAR logs."""

from __future__ import annotations

import json
import sqlite3
import threading
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parent.parent.parent
DB_PATH = REPO_ROOT / "data" / "soc.db"

_DB_LOCK = threading.Lock()


def _connect() -> sqlite3.Connection:
    DB_PATH.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(DB_PATH), check_same_thread=False)
    conn.row_factory = sqlite3.Row
    return conn


def init_db() -> None:
    """Initialize SQLite schema if tables do not already exist."""
    with _DB_LOCK:
        with _connect() as conn:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS live_alerts (
                    alert_id TEXT PRIMARY KEY,
                    seq_num INTEGER NOT NULL,
                    title TEXT NOT NULL,
                    display_title TEXT,
                    severity TEXT NOT NULL,
                    source TEXT NOT NULL,
                    timestamp TEXT NOT NULL,
                    raw_payload_json TEXT NOT NULL,
                    triage_json TEXT,
                    review_status TEXT NOT NULL DEFAULT 'open',
                    analyst_feedback TEXT,
                    reviewed_at TEXT,
                    created_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS alert_reviews (
                    alert_id TEXT PRIMARY KEY,
                    review_status TEXT NOT NULL DEFAULT 'open',
                    analyst_feedback TEXT,
                    reviewed_at TEXT,
                    updated_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS intel_cache (
                    ip TEXT PRIMARY KEY,
                    data_json TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS soar_audit_logs (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    timestamp TEXT NOT NULL,
                    action TEXT NOT NULL,
                    status TEXT NOT NULL,
                    alert_id TEXT NOT NULL,
                    target TEXT NOT NULL,
                    triggered_by TEXT NOT NULL,
                    message TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS blocklist (
                    ip TEXT PRIMARY KEY,
                    alert_id TEXT NOT NULL,
                    blocked_at TEXT NOT NULL,
                    rule TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS copilot_messages (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    alert_id TEXT NOT NULL,
                    role TEXT NOT NULL,
                    content TEXT NOT NULL,
                    created_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS context_rules (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    rule_text TEXT NOT NULL,
                    enabled INTEGER NOT NULL DEFAULT 1,
                    created_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS soc_policies (
                    key TEXT PRIMARY KEY,
                    value TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS demo_runs (
                    run_id TEXT PRIMARY KEY,
                    scenario_id TEXT NOT NULL,
                    status TEXT NOT NULL,
                    notify_discord INTEGER NOT NULL DEFAULT 0,
                    current_step INTEGER NOT NULL DEFAULT 0,
                    total_steps INTEGER NOT NULL DEFAULT 0,
                    steps_json TEXT NOT NULL,
                    primary_incident_id TEXT,
                    started_at TEXT NOT NULL,
                    finished_at TEXT
                );

                CREATE TABLE IF NOT EXISTS investigation_snapshots (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    alert_id TEXT NOT NULL,
                    run_number INTEGER NOT NULL,
                    status_outcome TEXT NOT NULL,
                    analyst_note TEXT,
                    verdict TEXT,
                    severity TEXT,
                    confidence REAL,
                    triage_snapshot_json TEXT,
                    provenance_snapshot_json TEXT,
                    investigated_at TEXT,
                    archived_at TEXT NOT NULL,
                    archive_reason TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_inv_snapshots_alert
                    ON investigation_snapshots(alert_id, run_number DESC);
                """
            )
            # Additive column migrations (never drop or recreate existing tables)
            cols = {
                row["name"]
                for row in conn.execute("PRAGMA table_info(live_alerts)").fetchall()
            }
            if "is_demo" not in cols:
                conn.execute(
                    "ALTER TABLE live_alerts ADD COLUMN is_demo INTEGER NOT NULL DEFAULT 0"
                )
            if "demo_run_id" not in cols:
                conn.execute("ALTER TABLE live_alerts ADD COLUMN demo_run_id TEXT")
            for col_name, col_type in (
                ("country_code", "TEXT"),
                ("isp", "TEXT"),
                ("domain", "TEXT"),
                ("usage_type", "TEXT"),
                ("total_reports", "INTEGER"),
                ("last_reported_at", "TEXT"),
                ("intel_feed_name", "TEXT"),
                ("intel_feed_url", "TEXT"),
                ("intel_fetched_at", "TEXT"),
                ("raw_intel_json", "TEXT"),
            ):
                if col_name not in cols:
                    conn.execute(
                        f"ALTER TABLE live_alerts ADD COLUMN {col_name} {col_type}"
                    )

            intel_cols = {
                row["name"]
                for row in conn.execute("PRAGMA table_info(intel_cache)").fetchall()
            }
            for col_name, col_type in (
                ("country_code", "TEXT"),
                ("isp", "TEXT"),
                ("domain", "TEXT"),
                ("usage_type", "TEXT"),
                ("total_reports", "INTEGER"),
                ("last_reported_at", "TEXT"),
                ("intel_fetched_at", "TEXT"),
                ("raw_intel_json", "TEXT"),
            ):
                if col_name not in intel_cols:
                    conn.execute(
                        f"ALTER TABLE intel_cache ADD COLUMN {col_name} {col_type}"
                    )


def next_live_sequence() -> int:
    """Return the next monotonic sequence number for LIVE-xxxx alert IDs."""
    with _DB_LOCK:
        with _connect() as conn:
            row = conn.execute("SELECT COALESCE(MAX(seq_num), 0) AS max_seq FROM live_alerts").fetchone()
            return int(row["max_seq"]) + 1


def save_live_alert(
    *,
    alert_id: str,
    seq_num: int,
    title: str,
    display_title: str | None,
    severity: str,
    source: str,
    timestamp: str,
    raw_payload: dict[str, Any],
    triage_data: dict[str, Any] | None = None,
    is_demo: bool = False,
    demo_run_id: str | None = None,
    intel_feed_name: str | None = None,
    intel_feed_url: str | None = None,
    intel_fetched_at: str | None = None,
) -> None:
    """Persist a webhook/honeypot-ingested live alert and its triage output."""
    now = datetime.now(timezone.utc).isoformat()
    with _DB_LOCK:
        with _connect() as conn:
            conn.execute(
                """
                INSERT OR REPLACE INTO live_alerts (
                    alert_id, seq_num, title, display_title, severity, source,
                    timestamp, raw_payload_json, triage_json, review_status,
                    analyst_feedback, reviewed_at, created_at, is_demo, demo_run_id,
                    intel_feed_name, intel_feed_url, intel_fetched_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'open', NULL, NULL, ?, ?, ?, ?, ?, ?)
                """,
                (
                    alert_id,
                    seq_num,
                    title,
                    display_title,
                    severity,
                    source,
                    timestamp,
                    json.dumps(raw_payload, ensure_ascii=False),
                    json.dumps(triage_data, ensure_ascii=False) if triage_data else None,
                    now,
                    1 if is_demo else 0,
                    demo_run_id,
                    intel_feed_name,
                    intel_feed_url,
                    intel_fetched_at,
                ),
            )


def update_live_alert_intel_proof(alert_id: str, intel: dict[str, Any]) -> None:
    """Non-destructively update only provenance/intel proof columns on an existing live alert."""
    raw_json = intel.get("raw_intel_json")
    raw_str = json.dumps(raw_json, ensure_ascii=False) if isinstance(raw_json, dict) else None
    with _DB_LOCK:
        with _connect() as conn:
            conn.execute(
                """
                UPDATE live_alerts
                SET country_code = COALESCE(?, country_code),
                    isp = COALESCE(?, isp),
                    domain = COALESCE(?, domain),
                    usage_type = COALESCE(?, usage_type),
                    total_reports = COALESCE(?, total_reports),
                    last_reported_at = COALESCE(?, last_reported_at),
                    intel_fetched_at = COALESCE(?, intel_fetched_at),
                    raw_intel_json = COALESCE(?, raw_intel_json)
                WHERE alert_id = ?
                """,
                (
                    intel.get("country_code"),
                    intel.get("isp"),
                    intel.get("domain"),
                    intel.get("usage_type"),
                    intel.get("total_reports"),
                    intel.get("last_reported_at"),
                    intel.get("intel_fetched_at"),
                    raw_str,
                    alert_id,
                ),
            )


def update_live_alert_triage(alert_id: str, triage_data: dict[str, Any]) -> None:
    """Update saved triage JSON for an existing live alert."""
    with _DB_LOCK:
        with _connect() as conn:
            conn.execute(
                "UPDATE live_alerts SET triage_json = ? WHERE alert_id = ?",
                (json.dumps(triage_data, ensure_ascii=False), alert_id),
            )


def count_threat_feed_last_24h() -> int:
    """Return count of non-demo THREAT-FEED alerts ingested in the rolling 24h window."""
    cutoff = (datetime.now(timezone.utc) - timedelta(hours=24)).isoformat()
    with _DB_LOCK:
        with _connect() as conn:
            row = conn.execute(
                """
                SELECT COUNT(*) AS cnt FROM live_alerts
                WHERE UPPER(source) = 'THREAT-FEED'
                  AND COALESCE(is_demo, 0) = 0
                  AND created_at >= ?
                """,
                (cutoff,),
            ).fetchone()
    return int(row["cnt"]) if row else 0


def list_live_alerts(limit: int = 100) -> list[dict[str, Any]]:
    """Return persisted live alerts ordered newest-first."""
    with _DB_LOCK:
        with _connect() as conn:
            rows = conn.execute(
                """
                SELECT * FROM live_alerts
                ORDER BY seq_num DESC
                LIMIT ?
                """,
                (limit,),
            ).fetchall()

    results: list[dict[str, Any]] = []
    for r in rows:
        results.append(
            {
                "alert_id": r["alert_id"],
                "title": r["title"],
                "display_title": r["display_title"],
                "severity": r["severity"],
                "source": r["source"],
                "timestamp": r["timestamp"],
                "is_live": True,
                "is_demo": bool(r["is_demo"]) if "is_demo" in r.keys() else False,
                "demo_run_id": r["demo_run_id"] if "demo_run_id" in r.keys() else None,
                "country_code": r["country_code"] if "country_code" in r.keys() else None,
                "isp": r["isp"] if "isp" in r.keys() else None,
                "domain": r["domain"] if "domain" in r.keys() else None,
                "usage_type": r["usage_type"] if "usage_type" in r.keys() else None,
                "total_reports": r["total_reports"] if "total_reports" in r.keys() else None,
                "last_reported_at": r["last_reported_at"] if "last_reported_at" in r.keys() else None,
                "intel_feed_name": r["intel_feed_name"] if "intel_feed_name" in r.keys() else None,
                "intel_feed_url": r["intel_feed_url"] if "intel_feed_url" in r.keys() else None,
                "intel_fetched_at": r["intel_fetched_at"] if "intel_fetched_at" in r.keys() else None,
                "raw_intel_json": (
                    json.loads(r["raw_intel_json"])
                    if "raw_intel_json" in r.keys() and r["raw_intel_json"]
                    else None
                ),
                "raw_payload": json.loads(r["raw_payload_json"]),
                "triage": json.loads(r["triage_json"]) if r["triage_json"] else None,
                "review_status": r["review_status"],
                "analyst_feedback": r["analyst_feedback"],
                "reviewed_at": r["reviewed_at"],
                "created_at": r["created_at"],
            }
        )
    return results


def count_live_alerts() -> int:
    with _DB_LOCK:
        with _connect() as conn:
            row = conn.execute("SELECT COUNT(*) AS cnt FROM live_alerts").fetchone()
            return int(row["cnt"])


def update_alert_review(
    alert_id: str,
    *,
    review_status: str | None = None,
    analyst_feedback: str | None = None,
) -> dict[str, Any]:
    """Persist analyst review status and/or feedback for any alert (LIVE or SAB)."""
    now = datetime.now(timezone.utc).isoformat()
    history_statuses = {"investigated", "resolved", "false_positive", "contained"}
    with _DB_LOCK:
        with _connect() as conn:
            live_row = conn.execute(
                "SELECT review_status, analyst_feedback, reviewed_at FROM live_alerts WHERE alert_id = ?",
                (alert_id,),
            ).fetchone()

            if live_row:
                new_status = review_status or live_row["review_status"]
                if review_status == "open":
                    new_feedback = analyst_feedback
                    reviewed_at = None
                else:
                    new_feedback = (
                        analyst_feedback
                        if analyst_feedback is not None
                        else live_row["analyst_feedback"]
                    )
                    reviewed_at = (
                        now
                        if review_status in history_statuses
                        else (live_row["reviewed_at"] or now)
                    )
                conn.execute(
                    """
                    UPDATE live_alerts
                    SET review_status = ?, analyst_feedback = ?, reviewed_at = ?
                    WHERE alert_id = ?
                    """,
                    (new_status, new_feedback, reviewed_at, alert_id),
                )
                return {
                    "alert_id": alert_id,
                    "review_status": new_status,
                    "analyst_feedback": new_feedback,
                    "reviewed_at": reviewed_at,
                }

            rev_row = conn.execute(
                "SELECT review_status, analyst_feedback, reviewed_at FROM alert_reviews WHERE alert_id = ?",
                (alert_id,),
            ).fetchone()
            new_status = review_status or (rev_row["review_status"] if rev_row else "open")
            if review_status == "open":
                new_feedback = analyst_feedback
                reviewed_at = None
            else:
                new_feedback = (
                    analyst_feedback
                    if analyst_feedback is not None
                    else (rev_row["analyst_feedback"] if rev_row else None)
                )
                reviewed_at = (
                    now
                    if review_status in history_statuses
                    else ((rev_row["reviewed_at"] if rev_row else None) or now)
                )
            conn.execute(
                """
                INSERT OR REPLACE INTO alert_reviews (
                    alert_id, review_status, analyst_feedback, reviewed_at, updated_at
                ) VALUES (?, ?, ?, ?, ?)
                """,
                (alert_id, new_status, new_feedback, reviewed_at, now),
            )
            return {
                "alert_id": alert_id,
                "review_status": new_status,
                "analyst_feedback": new_feedback,
                "reviewed_at": reviewed_at,
            }


def get_alert_reviews_map() -> dict[str, dict[str, Any]]:
    """Return a map of alert_id -> review metadata for non-live alerts."""
    with _DB_LOCK:
        with _connect() as conn:
            rows = conn.execute("SELECT * FROM alert_reviews").fetchall()
    return {
        r["alert_id"]: {
            "review_status": r["review_status"],
            "analyst_feedback": r["analyst_feedback"],
            "reviewed_at": r["reviewed_at"],
        }
        for r in rows
    }


def _sanitize_triage_snapshot(triage_data: dict[str, Any] | None) -> dict[str, Any] | None:
    if not isinstance(triage_data, dict):
        return None
    sanitized = dict(triage_data)
    ti = sanitized.get("threat_intel")
    if isinstance(ti, dict):
        ti_clean = dict(ti)
        ti_clean.pop("api_key", None)
        sanitized["threat_intel"] = ti_clean
    return sanitized


def archive_investigation_snapshot(
    alert_id: str,
    *,
    status_outcome: str,
    archive_reason: str,
    analyst_note: str | None = None,
    fallback_alert: dict[str, Any] | None = None,
) -> dict[str, Any] | None:
    """Persist an immutable investigation snapshot without duplicating identical back-to-back runs."""
    now = datetime.now(timezone.utc).isoformat()
    with _DB_LOCK:
        with _connect() as conn:
            live_row = conn.execute(
                "SELECT * FROM live_alerts WHERE alert_id = ?",
                (alert_id,),
            ).fetchone()

            triage_obj: dict[str, Any] | None = None
            prov_obj: dict[str, Any] | None = None
            severity: str | None = None
            investigated_at: str | None = None

            if live_row:
                keys = set(live_row.keys())
                severity = live_row["severity"]
                investigated_at = live_row["reviewed_at"] or now
                if live_row["triage_json"]:
                    try:
                        triage_obj = _sanitize_triage_snapshot(json.loads(live_row["triage_json"]))
                    except Exception:
                        triage_obj = None
                prov_obj = {
                    "country_code": live_row["country_code"] if "country_code" in keys else None,
                    "isp": live_row["isp"] if "isp" in keys else None,
                    "domain": live_row["domain"] if "domain" in keys else None,
                    "usage_type": live_row["usage_type"] if "usage_type" in keys else None,
                    "total_reports": live_row["total_reports"] if "total_reports" in keys else None,
                    "last_reported_at": live_row["last_reported_at"] if "last_reported_at" in keys else None,
                    "intel_feed_name": live_row["intel_feed_name"] if "intel_feed_name" in keys else None,
                    "intel_feed_url": live_row["intel_feed_url"] if "intel_feed_url" in keys else None,
                    "intel_fetched_at": live_row["intel_fetched_at"] if "intel_fetched_at" in keys else None,
                }
            elif fallback_alert:
                severity = str(fallback_alert.get("severity") or "medium")
                investigated_at = str(fallback_alert.get("reviewed_at") or now)
                prov_obj = fallback_alert.get("provenance") if isinstance(fallback_alert.get("provenance"), dict) else None

            verdict = str(triage_obj.get("verdict")) if isinstance(triage_obj, dict) and triage_obj.get("verdict") else None
            confidence = (
                float(triage_obj["confidence"])
                if isinstance(triage_obj, dict) and triage_obj.get("confidence") is not None
                else None
            )
            triage_str = json.dumps(triage_obj, ensure_ascii=False, sort_keys=True) if triage_obj else None
            prov_str = json.dumps(prov_obj, ensure_ascii=False, sort_keys=True) if prov_obj else None

            latest = conn.execute(
                """
                SELECT * FROM investigation_snapshots
                WHERE alert_id = ?
                ORDER BY run_number DESC, id DESC
                LIMIT 1
                """,
                (alert_id,),
            ).fetchone()

            if latest and (
                latest["status_outcome"] == status_outcome
                and latest["verdict"] == verdict
                and latest["investigated_at"] == investigated_at
                and latest["triage_snapshot_json"] == triage_str
                and (latest["analyst_note"] or "") == (analyst_note or "")
            ):
                return {
                    "id": latest["id"],
                    "alert_id": latest["alert_id"],
                    "run_number": latest["run_number"],
                    "status_outcome": latest["status_outcome"],
                    "analyst_note": latest["analyst_note"],
                    "verdict": latest["verdict"],
                    "severity": latest["severity"],
                    "confidence": latest["confidence"],
                    "triage_snapshot": json.loads(latest["triage_snapshot_json"])
                    if latest["triage_snapshot_json"]
                    else None,
                    "provenance_snapshot": json.loads(latest["provenance_snapshot_json"])
                    if latest["provenance_snapshot_json"]
                    else None,
                    "investigated_at": latest["investigated_at"],
                    "archived_at": latest["archived_at"],
                    "archive_reason": latest["archive_reason"],
                }

            next_run = (int(latest["run_number"]) + 1) if latest else 1
            cur = conn.execute(
                """
                INSERT INTO investigation_snapshots (
                    alert_id, run_number, status_outcome, analyst_note,
                    verdict, severity, confidence, triage_snapshot_json,
                    provenance_snapshot_json, investigated_at, archived_at, archive_reason
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    alert_id,
                    next_run,
                    status_outcome,
                    analyst_note,
                    verdict,
                    severity,
                    confidence,
                    triage_str,
                    prov_str,
                    investigated_at,
                    now,
                    archive_reason,
                ),
            )
            return {
                "id": cur.lastrowid,
                "alert_id": alert_id,
                "run_number": next_run,
                "status_outcome": status_outcome,
                "analyst_note": analyst_note,
                "verdict": verdict,
                "severity": severity,
                "confidence": confidence,
                "triage_snapshot": triage_obj,
                "provenance_snapshot": prov_obj,
                "investigated_at": investigated_at,
                "archived_at": now,
                "archive_reason": archive_reason,
            }


def list_investigation_snapshots(alert_id: str) -> list[dict[str, Any]]:
    """Return all archived investigation snapshots for an alert, newest first."""
    with _DB_LOCK:
        with _connect() as conn:
            rows = conn.execute(
                """
                SELECT * FROM investigation_snapshots
                WHERE alert_id = ?
                ORDER BY run_number DESC, id DESC
                """,
                (alert_id,),
            ).fetchall()
    return [
        {
            "id": r["id"],
            "alert_id": r["alert_id"],
            "run_number": r["run_number"],
            "status_outcome": r["status_outcome"],
            "analyst_note": r["analyst_note"],
            "verdict": r["verdict"],
            "severity": r["severity"],
            "confidence": r["confidence"],
            "triage_snapshot": json.loads(r["triage_snapshot_json"])
            if r["triage_snapshot_json"]
            else None,
            "provenance_snapshot": json.loads(r["provenance_snapshot_json"])
            if r["provenance_snapshot_json"]
            else None,
            "investigated_at": r["investigated_at"],
            "archived_at": r["archived_at"],
            "archive_reason": r["archive_reason"],
        }
        for r in rows
    ]


def get_investigation_run_counts() -> dict[str, int]:
    """Return {alert_id: snapshot_count} for alerts with archived investigations."""
    with _DB_LOCK:
        with _connect() as conn:
            rows = conn.execute(
                """
                SELECT alert_id, COUNT(*) AS cnt
                FROM investigation_snapshots
                GROUP BY alert_id
                """
            ).fetchall()
    return {str(r["alert_id"]): int(r["cnt"]) for r in rows}


def get_cached_intel(ip: str) -> dict[str, Any] | None:
    with _DB_LOCK:
        with _connect() as conn:
            row = conn.execute(
                """
                SELECT data_json, country_code, isp, domain, usage_type,
                       total_reports, last_reported_at, intel_fetched_at, raw_intel_json
                FROM intel_cache WHERE ip = ?
                """,
                (ip,),
            ).fetchone()
    if not row:
        return None
    data = json.loads(row["data_json"])
    for key in (
        "country_code",
        "isp",
        "domain",
        "usage_type",
        "total_reports",
        "last_reported_at",
        "intel_fetched_at",
    ):
        if row[key] is not None and not data.get(key):
            data[key] = row[key]
    if row["raw_intel_json"] and not data.get("raw_intel_json"):
        data["raw_intel_json"] = json.loads(row["raw_intel_json"])
    return data


def set_cached_intel(ip: str, data: dict[str, Any]) -> None:
    now = datetime.now(timezone.utc).isoformat()
    raw_json = data.get("raw_intel_json")
    raw_str = json.dumps(raw_json, ensure_ascii=False) if isinstance(raw_json, dict) else None
    with _DB_LOCK:
        with _connect() as conn:
            conn.execute(
                """
                INSERT OR REPLACE INTO intel_cache (
                    ip, data_json, updated_at, country_code, isp, domain,
                    usage_type, total_reports, last_reported_at, intel_fetched_at, raw_intel_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    ip,
                    json.dumps(data, ensure_ascii=False),
                    now,
                    data.get("country_code"),
                    data.get("isp"),
                    data.get("domain"),
                    data.get("usage_type"),
                    data.get("total_reports"),
                    data.get("last_reported_at"),
                    data.get("intel_fetched_at") or now,
                    raw_str,
                ),
            )


def insert_soar_audit_log(entry: dict[str, Any]) -> dict[str, Any]:
    with _DB_LOCK:
        with _connect() as conn:
            conn.execute(
                """
                INSERT INTO soar_audit_logs (
                    timestamp, action, status, alert_id, target, triggered_by, message
                ) VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    entry["timestamp"],
                    entry["action"],
                    entry["status"],
                    entry["alert_id"],
                    entry["target"],
                    entry["triggered_by"],
                    entry["message"],
                ),
            )
    return entry


def list_soar_audit_logs(limit: int = 25) -> list[dict[str, Any]]:
    with _DB_LOCK:
        with _connect() as conn:
            rows = conn.execute(
                """
                SELECT timestamp, action, status, alert_id, target, triggered_by, message
                FROM soar_audit_logs
                ORDER BY id DESC
                LIMIT ?
                """,
                (limit,),
            ).fetchall()
    return [dict(r) for r in rows]


def upsert_blocklist_ip(ip: str, alert_id: str, blocked_at: str, rule: str) -> bool:
    """Insert IP into blocklist; returns True if newly inserted, False if already present."""
    with _DB_LOCK:
        with _connect() as conn:
            existing = conn.execute("SELECT 1 FROM blocklist WHERE ip = ?", (ip,)).fetchone()
            if existing:
                return False
            conn.execute(
                "INSERT INTO blocklist (ip, alert_id, blocked_at, rule) VALUES (?, ?, ?, ?)",
                (ip, alert_id, blocked_at, rule),
            )
            return True


def list_blocklist() -> list[dict[str, Any]]:
    with _DB_LOCK:
        with _connect() as conn:
            rows = conn.execute(
                "SELECT ip, alert_id, blocked_at, rule FROM blocklist ORDER BY blocked_at DESC"
            ).fetchall()
    return [dict(r) for r in rows]


def add_copilot_message(alert_id: str, role: str, content: str) -> dict[str, Any]:
    now = datetime.now(timezone.utc).isoformat()
    with _DB_LOCK:
        with _connect() as conn:
            cur = conn.execute(
                """
                INSERT INTO copilot_messages (alert_id, role, content, created_at)
                VALUES (?, ?, ?, ?)
                """,
                (alert_id, role, content, now),
            )
            return {
                "id": cur.lastrowid,
                "alert_id": alert_id,
                "role": role,
                "content": content,
                "created_at": now,
            }


def list_copilot_messages(alert_id: str) -> list[dict[str, Any]]:
    with _DB_LOCK:
        with _connect() as conn:
            rows = conn.execute(
                """
                SELECT id, alert_id, role, content, created_at
                FROM copilot_messages
                WHERE alert_id = ?
                ORDER BY id ASC
                """,
                (alert_id,),
            ).fetchall()
    return [dict(r) for r in rows]


def add_context_rule(rule_text: str) -> dict[str, Any]:
    now = datetime.now(timezone.utc).isoformat()
    with _DB_LOCK:
        with _connect() as conn:
            cur = conn.execute(
                "INSERT INTO context_rules (rule_text, enabled, created_at) VALUES (?, 1, ?)",
                (rule_text.strip(), now),
            )
            return {
                "id": cur.lastrowid,
                "rule_text": rule_text.strip(),
                "enabled": True,
                "created_at": now,
            }


def list_context_rules(only_enabled: bool = False) -> list[dict[str, Any]]:
    query = "SELECT id, rule_text, enabled, created_at FROM context_rules"
    if only_enabled:
        query += " WHERE enabled = 1"
    query += " ORDER BY id DESC"
    with _DB_LOCK:
        with _connect() as conn:
            rows = conn.execute(query).fetchall()
    return [
        {
            "id": r["id"],
            "rule_text": r["rule_text"],
            "enabled": bool(r["enabled"]),
            "created_at": r["created_at"],
        }
        for r in rows
    ]


def toggle_context_rule(rule_id: int, enabled: bool) -> dict[str, Any] | None:
    with _DB_LOCK:
        with _connect() as conn:
            conn.execute(
                "UPDATE context_rules SET enabled = ? WHERE id = ?",
                (1 if enabled else 0, rule_id),
            )
            row = conn.execute(
                "SELECT id, rule_text, enabled, created_at FROM context_rules WHERE id = ?",
                (rule_id,),
            ).fetchone()
    if not row:
        return None
    return {
        "id": row["id"],
        "rule_text": row["rule_text"],
        "enabled": bool(row["enabled"]),
        "created_at": row["created_at"],
    }


def delete_context_rule(rule_id: int) -> bool:
    with _DB_LOCK:
        with _connect() as conn:
            cur = conn.execute("DELETE FROM context_rules WHERE id = ?", (rule_id,))
            return cur.rowcount > 0


DEFAULT_POLICIES: dict[str, str] = {
    "auto_notify_threshold": "true_positive_only",
    "require_approval_block_ip": "false",
    "soar_mode": "active",
}


def get_policies() -> dict[str, str]:
    with _DB_LOCK:
        with _connect() as conn:
            rows = conn.execute("SELECT key, value FROM soc_policies").fetchall()
    merged = dict(DEFAULT_POLICIES)
    for r in rows:
        merged[r["key"]] = r["value"]
    return merged


def update_policies(updates: dict[str, str]) -> dict[str, str]:
    with _DB_LOCK:
        with _connect() as conn:
            for k, v in updates.items():
                if k in DEFAULT_POLICIES:
                    conn.execute(
                        "INSERT OR REPLACE INTO soc_policies (key, value) VALUES (?, ?)",
                        (k, str(v)),
                    )
    return get_policies()


def save_demo_run(run_data: dict[str, Any]) -> None:
    with _DB_LOCK:
        with _connect() as conn:
            conn.execute(
                """
                INSERT OR REPLACE INTO demo_runs (
                    run_id, scenario_id, status, notify_discord, current_step,
                    total_steps, steps_json, primary_incident_id, started_at, finished_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    run_data["run_id"],
                    run_data["scenario_id"],
                    run_data["status"],
                    1 if run_data.get("notify_discord") else 0,
                    run_data.get("current_step", 0),
                    run_data.get("total_steps", 0),
                    json.dumps(run_data.get("steps", []), ensure_ascii=False),
                    run_data.get("primary_incident_id"),
                    run_data["started_at"],
                    run_data.get("finished_at"),
                ),
            )


def get_latest_demo_run() -> dict[str, Any] | None:
    with _DB_LOCK:
        with _connect() as conn:
            row = conn.execute(
                "SELECT * FROM demo_runs ORDER BY started_at DESC LIMIT 1"
            ).fetchone()
    if not row:
        return None
    return {
        "run_id": row["run_id"],
        "scenario_id": row["scenario_id"],
        "status": row["status"],
        "notify_discord": bool(row["notify_discord"]),
        "current_step": row["current_step"],
        "total_steps": row["total_steps"],
        "steps": json.loads(row["steps_json"]),
        "primary_incident_id": row["primary_incident_id"],
        "started_at": row["started_at"],
        "finished_at": row["finished_at"],
    }


def count_demo_alerts() -> int:
    with _DB_LOCK:
        with _connect() as conn:
            row = conn.execute(
                "SELECT COUNT(*) AS cnt FROM live_alerts WHERE is_demo = 1"
            ).fetchone()
            return int(row["cnt"])


def delete_demo_data() -> int:
    """Delete ONLY demo alerts (is_demo = 1) and their linked demo artifacts."""
    with _DB_LOCK:
        with _connect() as conn:
            demo_ids = [
                r["alert_id"]
                for r in conn.execute(
                    "SELECT alert_id FROM live_alerts WHERE is_demo = 1"
                ).fetchall()
            ]
            if demo_ids:
                placeholders = ",".join("?" for _ in demo_ids)
                conn.execute(
                    f"DELETE FROM copilot_messages WHERE alert_id IN ({placeholders})",
                    demo_ids,
                )
                conn.execute(
                    f"DELETE FROM soar_audit_logs WHERE alert_id IN ({placeholders})",
                    demo_ids,
                )
                conn.execute(
                    f"DELETE FROM blocklist WHERE alert_id IN ({placeholders})",
                    demo_ids,
                )
            cur = conn.execute("DELETE FROM live_alerts WHERE is_demo = 1")
            conn.execute("DELETE FROM demo_runs")
            return int(cur.rowcount)

