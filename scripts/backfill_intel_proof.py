"""Non-destructive backfill for external Threat Intel provenance on existing LIVE alerts.

Enriches ONLY existing persisted LIVE (is_demo = 0) public IPs missing
`country_code` or `raw_intel_json`, updating only provenance columns without
touching verdicts, review statuses, or deleting any rows.

Usage:
    backend/.venv/bin/python scripts/backfill_intel_proof.py --dry-run --env-file backend/.env --limit 15
    backend/.venv/bin/python scripts/backfill_intel_proof.py --env-file backend/.env --limit 15
"""

from __future__ import annotations

import argparse
import ipaddress
import os
import sys
import time
from pathlib import Path

from dotenv import load_dotenv

REPO_ROOT = Path(__file__).resolve().parent.parent
BACKEND_DIR = REPO_ROOT / "backend"
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from app.db import init_db, list_live_alerts, update_live_alert_intel_proof  # noqa: E402
from app.enrichment.threat_intel import enrich_ip, extract_source_ip  # noqa: E402

_RFC5737_NETS = (
    ipaddress.ip_network("192.0.2.0/24"),
    ipaddress.ip_network("198.51.100.0/24"),
    ipaddress.ip_network("203.0.113.0/24"),
)


def _is_eligible_public_ip(ip_str: str) -> bool:
    if not ip_str or ip_str == "unknown":
        return False
    try:
        ip_obj = ipaddress.ip_address(ip_str)
    except ValueError:
        return False
    if (
        ip_obj.is_private
        or ip_obj.is_loopback
        or ip_obj.is_multicast
        or ip_obj.is_link_local
        or ip_obj.is_reserved
        or ip_obj.is_unspecified
    ):
        return False
    if isinstance(ip_obj, ipaddress.IPv4Address) and any(
        ip_obj in net for net in _RFC5737_NETS
    ):
        return False
    return True


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Backfill AbuseIPDB provenance columns on existing LIVE alerts."
    )
    parser.add_argument("--dry-run", action="store_true", help="List qualifying alerts without API/DB writes.")
    parser.add_argument("--limit", type=int, default=15, help="Max alerts to backfill (default: 15).")
    parser.add_argument("--delay", type=float, default=1.0, help="Seconds between API lookups (default: 1.0).")
    parser.add_argument("--env-file", type=Path, default=BACKEND_DIR / ".env", help="Path to .env file.")
    return parser.parse_args()


def main() -> None:
    args = parse_args()
    if args.env_file and args.env_file.exists():
        load_dotenv(dotenv_path=args.env_file)

    init_db()
    rows = list_live_alerts(limit=200)

    candidates = []
    for r in rows:
        if r.get("is_demo"):
            continue
        sip = extract_source_ip(r.get("raw_payload") or {})
        if not _is_eligible_public_ip(sip):
            continue
        if r.get("country_code") and r.get("raw_intel_json"):
            continue
        candidates.append((r["alert_id"], sip))
        if len(candidates) >= args.limit:
            break

    print(f"[Backfill] Found {len(candidates)} eligible LIVE alert(s) missing provenance/raw_intel_json.")
    if not candidates:
        return

    if args.dry_run:
        for aid, sip in candidates:
            print(f"  [DRY-RUN] {aid} | sip={sip}")
        return

    if not os.getenv("ABUSEIPDB_API_KEY", "").strip():
        print("[Backfill] ABUSEIPDB_API_KEY is not set; skipping remote AbuseIPDB lookups.")
        return

    for idx, (aid, sip) in enumerate(candidates, start=1):
        intel = enrich_ip({"sip": sip})
        update_live_alert_intel_proof(aid, intel)
        cc = intel.get("country_code") or "—"
        isp = intel.get("isp") or "—"
        print(f"  [{idx}/{len(candidates)}] {aid} | sip={sip} | country={cc} | isp={isp}")
        if idx < len(candidates) and args.delay > 0:
            time.sleep(args.delay)


if __name__ == "__main__":
    main()

