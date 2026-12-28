"""Source IP (sip) Threat Intel Enrichment via AbuseIPDB v2 or deterministic local fallback."""

from __future__ import annotations

import ipaddress
import os
from datetime import datetime, timezone
from functools import lru_cache
from pathlib import Path
from typing import Any

import httpx
from dotenv import load_dotenv

from app.db import get_cached_intel, set_cached_intel

BACKEND_ENV_PATH = Path(__file__).resolve().parent.parent.parent / ".env"
load_dotenv(dotenv_path=BACKEND_ENV_PATH)

ABUSEIPDB_URL = "https://api.abuseipdb.com/api/v2/check"

# Built-in sample indicator set for deterministic offline/demo enrichment
KNOWN_BAD_INDICATORS: dict[str, str] = {
    "185.220.101.47": "Known Tor exit node associated with automated scanning",
    "45.133.1.92": "Known bulletproof hosting / credential-stuffing scanner",
    "204.215.41.40": "Observed exploit delivery source (Log4j / RCE probes)",
    "198.51.100.42": "Demo threat-intel indicator: high-confidence C2 scanner",
}

RFC5737_TEST_NETS = (
    ipaddress.ip_network("192.0.2.0/24"),
    ipaddress.ip_network("198.51.100.0/24"),
    ipaddress.ip_network("203.0.113.0/24"),
)


def _demo_rfc5737_intel(ip_str: str) -> dict[str, Any] | None:
    """Return synthetic DEMO_INTEL for RFC 5737 documentation IPs without hitting AbuseIPDB."""
    try:
        ip_obj = ipaddress.ip_address(ip_str)
    except ValueError:
        return None
    if not any(ip_obj in net for net in RFC5737_TEST_NETS):
        return None

    if ip_str.startswith("203.0.113."):
        score = 88
        note = "RFC 5737 TEST-NET-3 documentation IP — simulated high-risk intrusion source."
    elif ip_str.startswith("198.51.100."):
        score = 74
        note = "RFC 5737 TEST-NET-2 documentation IP — simulated scanner/SQLi source."
    else:
        score = 5
        note = "RFC 5737 TEST-NET-1 documentation IP — simulated benign client."

    return {
        "ip": ip_str,
        "is_private": False,
        "abuse_confidence_score": score,
        "source": "demo_intel",
        "summary": note,
    }


def extract_source_ip(raw_payload: dict[str, Any]) -> str:
    """Extract source IP from SecAlertBench (`sip`) or common SIEM keys."""
    for key in ("sip", "src_ip", "source_ip", "client_ip"):
        val = raw_payload.get(key)
        if val is not None and str(val).strip():
            return str(val).strip()
    return ""


def _is_private_ip(ip_str: str) -> bool:
    try:
        ip_obj = ipaddress.ip_address(ip_str)
        return ip_obj.is_private or ip_obj.is_loopback or ip_obj.is_reserved
    except ValueError:
        return False


def _local_intel(ip_str: str, reason_suffix: str = "") -> dict[str, Any]:
    """Deterministic local IP reputation fallback."""
    if not ip_str:
        return {
            "ip": "unknown",
            "is_private": False,
            "abuse_confidence_score": 0,
            "source": "local_intel",
            "summary": "No source IP present in alert payload.",
        }

    is_priv = _is_private_ip(ip_str)
    if is_priv:
        return {
            "ip": ip_str,
            "is_private": True,
            "abuse_confidence_score": 0,
            "source": "local_intel",
            "summary": f"Private/RFC1918 internal IP ({ip_str}).{reason_suffix}",
        }

    if ip_str in KNOWN_BAD_INDICATORS:
        return {
            "ip": ip_str,
            "is_private": False,
            "abuse_confidence_score": 92,
            "source": "local_intel",
            "summary": f"Flagged in local threat intel: {KNOWN_BAD_INDICATORS[ip_str]}.{reason_suffix}",
        }

    return {
        "ip": ip_str,
        "is_private": False,
        "abuse_confidence_score": 10,
        "source": "local_intel",
        "summary": f"Public IP ({ip_str}) with no local threat-intel hits.{reason_suffix}",
    }


@lru_cache(maxsize=512)
def _query_abuseipdb_cached(ip_str: str, api_key: str) -> dict[str, Any] | None:
    """Query AbuseIPDB v2 /check endpoint with 3s timeout and in-memory caching."""
    try:
        with httpx.Client(timeout=3.0) as client:
            resp = client.get(
                ABUSEIPDB_URL,
                params={"ipAddress": ip_str, "maxAgeInDays": "90"},
                headers={"Key": api_key, "Accept": "application/json"},
            )
            resp.raise_for_status()
            data = resp.json().get("data", {})
            score = int(data.get("abuseConfidenceScore", 0))
            reports = int(data.get("totalReports", 0))
            country = str(data.get("countryCode") or "").strip().upper() or None
            isp = str(data.get("isp") or "").strip() or None
            domain = str(data.get("domain") or "").strip() or None
            usage_type = str(data.get("usageType") or "").strip() or None
            last_reported_at = str(data.get("lastReportedAt") or "").strip() or None
            fetched_at = datetime.now(timezone.utc).isoformat()

            # Strictly sanitized AbuseIPDB payload (zero API keys or auth headers)
            sanitized_raw = {
                "ipAddress": data.get("ipAddress") or ip_str,
                "isPublic": data.get("isPublic"),
                "ipVersion": data.get("ipVersion"),
                "isWhitelisted": data.get("isWhitelisted"),
                "abuseConfidenceScore": score,
                "countryCode": country,
                "usageType": usage_type,
                "isp": isp,
                "domain": domain,
                "totalReports": reports,
                "numDistinctUsers": data.get("numDistinctUsers"),
                "lastReportedAt": last_reported_at,
            }

            return {
                "ip": ip_str,
                "is_private": bool(data.get("isPublic") is False),
                "abuse_confidence_score": score,
                "country_code": country,
                "isp": isp,
                "domain": domain,
                "usage_type": usage_type,
                "total_reports": reports,
                "last_reported_at": last_reported_at,
                "intel_fetched_at": fetched_at,
                "raw_intel_json": sanitized_raw,
                "source": "abuseipdb",
                "summary": (
                    f"AbuseIPDB score {score}/100 ({reports} reports, {country or 'unknown'}, {isp or 'unknown ISP'})."
                ),
            }
    except Exception:
        return None


def enrich_ip(raw_payload: dict[str, Any]) -> dict[str, Any]:
    """Enrich the alert's source IP (`sip`) using RFC 5737 demo intel, SQLite cache, AbuseIPDB v2, or local_intel."""
    ip_str = extract_source_ip(raw_payload)
    if not ip_str:
        return _local_intel(ip_str)

    demo_intel = _demo_rfc5737_intel(ip_str)
    if demo_intel is not None:
        return demo_intel

    if _is_private_ip(ip_str):
        return _local_intel(ip_str)

    cached = get_cached_intel(ip_str)
    if cached is not None:
        return cached

    load_dotenv(dotenv_path=BACKEND_ENV_PATH)
    api_key = os.getenv("ABUSEIPDB_API_KEY", "").strip()
    if api_key:
        remote = _query_abuseipdb_cached(ip_str, api_key)
        if remote is not None:
            set_cached_intel(ip_str, remote)
            return remote
        return _local_intel(ip_str, reason_suffix=" (AbuseIPDB unavailable, used local fallback)")

    return _local_intel(ip_str)

