"""SQLite persistence layer for live alerts, triage results, intel cache, and SOAR logs."""

from __future__ import annotations

import json
import sqlite3
import threading
from datetime import datetime, timezone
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
                    analyst_feedback, reviewed_at, created_at, is_demo, demo_run_id
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'open', NULL, NULL, ?, ?, ?)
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
    with _DB_LOCK:
        with _connect() as conn:
            live_row = conn.execute(
                "SELECT review_status, analyst_feedback, reviewed_at FROM live_alerts WHERE alert_id = ?",
                (alert_id,),
            ).fetchone()

            if live_row:
                new_status = review_status or live_row["review_status"]
                new_feedback = (
                    analyst_feedback
                    if analyst_feedback is not None
                    else live_row["analyst_feedback"]
                )
                reviewed_at = live_row["reviewed_at"] or now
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
            new_feedback = (
                analyst_feedback
                if analyst_feedback is not None
                else (rev_row["analyst_feedback"] if rev_row else None)
            )
            reviewed_at = (rev_row["reviewed_at"] if rev_row else None) or now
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


def get_cached_intel(ip: str) -> dict[str, Any] | None:
    with _DB_LOCK:
        with _connect() as conn:
            row = conn.execute(
                "SELECT data_json FROM intel_cache WHERE ip = ?",
                (ip,),
            ).fetchone()
    if not row:
        return None
    return json.loads(row["data_json"])


def set_cached_intel(ip: str, data: dict[str, Any]) -> None:
    now = datetime.now(timezone.utc).isoformat()
    with _DB_LOCK:
        with _connect() as conn:
            conn.execute(
                "INSERT OR REPLACE INTO intel_cache (ip, data_json, updated_at) VALUES (?, ?, ?)",
                (ip, json.dumps(data, ensure_ascii=False), now),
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

