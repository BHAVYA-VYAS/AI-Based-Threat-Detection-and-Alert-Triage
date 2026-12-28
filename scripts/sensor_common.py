"""Shared pure-stdlib heuristic tagger, rate-limiter, and ingest forwarder.

Used by both `scripts/live_honeypot_sensor.py` and `scripts/log_tail_collector.py`
so the honeypot container can run completely isolated with zero backend code.
"""

from __future__ import annotations

import json
import re
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from collections import defaultdict, deque
from typing import Any

# Deterministic probe patterns (ordered by specificity)
_PROBE_RULES: tuple[tuple[re.Pattern[str], str, str], ...] = (
    (
        re.compile(r"\$\{jndi:(?:ldap|ldaps|rmi|dns|iiop|http)://", re.IGNORECASE),
        "Apache Log4j2 JNDI Probe",
        "Code Execution",
    ),
    (
        re.compile(
            r"(?:union\s+(?:all\s+)?select|'\s*or\s+1\s*=\s*1|\bsleep\s*\(|\binstr\s*\(|--\s*$)",
            re.IGNORECASE,
        ),
        "SQL Injection Probe",
        "SQL Injection",
    ),
    (
        re.compile(r"(?:<script\b|onerror\s*=|onload\s*=|javascript:)", re.IGNORECASE),
        "Cross-Site Scripting (XSS) Probe",
        "Cross-Site Scripting (XSS)",
    ),
    (
        re.compile(r"(?:\.\./|\.\.\\|/etc/passwd|/etc/shadow)", re.IGNORECASE),
        "Path Traversal / LFI Probe",
        "Directory Traversal",
    ),
    (
        re.compile(r"(?:;\s*(?:cat|id|whoami|uname|wget|curl)\b|\|\s*(?:id|cat|sh|bash)\b|\$\([^)]+\)|`[^`]+`)", re.IGNORECASE),
        "OS Command Injection Probe",
        "Command Execution",
    ),
    (
        re.compile(
            r"(?:/\.env\b|/\.git\b|/wp-login\.php\b|/phpmyadmin\b|/actuator\b|/admin\b)",
            re.IGNORECASE,
        ),
        "Sensitive File / Admin Probing",
        "Sensitive File / Info Exposure",
    ),
)

_SCANNER_UA_RE = re.compile(
    r"\b(?:sqlmap|nikto|nmap|nuclei|zgrab|masscan|dirbuster|gobuster|ffuf|wfuzz|acunetix)\b",
    re.IGNORECASE,
)


def classify_http_probe(
    *,
    uri: str = "",
    parameter: str = "",
    req_body: str = "",
    req_header: str = "",
    user_agent: str = "",
) -> tuple[str, str, bool]:
    """Return (rule_name, attack_type, is_suspicious) without mutating raw fields."""
    decoded_uri = urllib.parse.unquote_plus(uri)
    decoded_param = urllib.parse.unquote_plus(parameter)
    decoded_body = urllib.parse.unquote_plus(req_body)
    combined = "\n".join((decoded_uri, decoded_param, decoded_body, req_header))
    for pattern, rule_name, attack_type in _PROBE_RULES:
        if pattern.search(combined):
            return rule_name, attack_type, True

    ua_text = user_agent or req_header
    if _SCANNER_UA_RE.search(ua_text):
        return "Automated Security Scanner Detected", "Automated Scanner / Tooling", True

    return "Unclassified HTTP Probe", "", False


class IngestRateLimiter:
    """Thread-safe per-IP rate limiter and short-window deduplicator."""

    def __init__(
        self,
        max_per_ip: int = 5,
        window_seconds: float = 60.0,
        dedup_seconds: float = 10.0,
    ) -> None:
        self.max_per_ip = max(1, max_per_ip)
        self.window_seconds = window_seconds
        self.dedup_seconds = dedup_seconds
        self._ip_hits: dict[str, deque[float]] = defaultdict(deque)
        self._recent_keys: dict[tuple[str, str, str, str], float] = {}
        self._lock = threading.Lock()

    def allow(self, sip: str, method: str, uri: str, rule_name: str) -> bool:
        now = time.monotonic()
        dedup_key = (sip, method, uri, rule_name)

        with self._lock:
            # Prune expired dedup keys periodically
            expired = [k for k, ts in self._recent_keys.items() if now - ts > self.dedup_seconds]
            for k in expired:
                del self._recent_keys[k]

            if dedup_key in self._recent_keys:
                return False

            hits = self._ip_hits[sip]
            while hits and (now - hits[0]) > self.window_seconds:
                hits.popleft()

            if len(hits) >= self.max_per_ip:
                return False

            hits.append(now)
            self._recent_keys[dedup_key] = now
            return True


def forward_to_ingest(
    ingest_url: str,
    payload: dict[str, Any],
    *,
    api_key: str = "",
    auto_triage: bool = True,
    timeout: float = 30.0,
) -> tuple[bool, str]:
    """POST captured alert payload to backend /api/ingest using stdlib urllib."""
    body = json.dumps({"payload": payload, "auto_triage": auto_triage}).encode("utf-8")
    headers = {"Content-Type": "application/json"}
    if api_key:
        headers["X-API-Key"] = api_key

    req = urllib.request.Request(ingest_url, data=body, headers=headers, method="POST")
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return True, f"HTTP {resp.status}"
    except urllib.error.HTTPError as exc:
        return False, f"HTTP {exc.code}: {exc.reason}"
    except Exception as exc:
        return False, str(exc)
