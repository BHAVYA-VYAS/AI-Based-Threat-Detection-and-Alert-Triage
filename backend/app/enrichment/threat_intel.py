"""Source IP (sip) Threat Intel Enrichment via AbuseIPDB v2 or deterministic local fallback."""

from __future__ import annotations

import ipaddress
import os
from functools import lru_cache
from pathlib import Path
from typing import Any

import httpx
from dotenv import load_dotenv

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
            country = data.get("countryCode") or "unknown"
            isp = data.get("isp") or "unknown ISP"
            return {
                "ip": ip_str,
                "is_private": bool(data.get("isPublic") is False),
                "abuse_confidence_score": score,
                "source": "abuseipdb",
                "summary": (
                    f"AbuseIPDB score {score}/100 ({reports} reports, {country}, {isp})."
                ),
            }
    except Exception:
        return None


def enrich_ip(raw_payload: dict[str, Any]) -> dict[str, Any]:
    """Enrich the alert's source IP (`sip`) using AbuseIPDB v2 or local_intel fallback."""
    ip_str = extract_source_ip(raw_payload)
    if not ip_str or _is_private_ip(ip_str):
        return _local_intel(ip_str)

    load_dotenv(dotenv_path=BACKEND_ENV_PATH)
    api_key = os.getenv("ABUSEIPDB_API_KEY", "").strip()
    if api_key:
        remote = _query_abuseipdb_cached(ip_str, api_key)
        if remote is not None:
            return remote
        return _local_intel(ip_str, reason_suffix=" (AbuseIPDB unavailable, used local fallback)")

    return _local_intel(ip_str)

