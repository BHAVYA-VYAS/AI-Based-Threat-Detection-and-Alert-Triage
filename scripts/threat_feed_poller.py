"""Passive, quota-aware threat-feed poller for SecAlertBench.

Fetches public malicious IOCs (plain-text IP blocklists, generic JSON IOC feeds,
or optional AbuseIPDB Blacklist) over HTTPS, deduplicates against a local TTL
state file (`data/threat_feed_state.json`), and forwards honest normalized alerts
to `POST /api/ingest`.

NOTE ON NORMALIZATION:
  Passive IP/IOC feeds do not contain raw HTTP attack payloads. This script sets
  transparent `[passive-threat-feed]` metadata labels in `uri`, `req_header`, and
  `req_body` instead of fabricating fake SQLi/Log4j exploit strings.

SECURITY:
  - Strictly passive: never connects to, pings, scans, or executes fetched IOCs.
  - Never prints or logs `INGEST_API_KEY` or `ABUSEIPDB_API_KEY`.

Usage:
    python3 scripts/threat_feed_poller.py --ip-feed-url https://feodotracker.abuse.ch/downloads/ipblocklist_recommended.txt --dry-run --limit 3
"""

from __future__ import annotations

import argparse
import hashlib
import ipaddress
import json
import os
import random
import time
import urllib.error
import urllib.request
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

MAX_FEED_BYTES = 2 * 1024 * 1024  # 2 MB cap on fetched feed responses
DEFAULT_STATE_PATH = Path("data/threat_feed_state.json")

# Verified unauthenticated HTTPS single-IP public threat feeds (note: availability can change; test with --dry-run)
GLOBAL_FEED_BUNDLE: tuple[tuple[str, str, str], ...] = (
    (
        "feodo-tracker",
        "https://feodotracker.abuse.ch/downloads/ipblocklist_recommended.txt",
        "Botnet / C2 Infrastructure",
    ),
    (
        "blocklist-de",
        "https://lists.blocklist.de/lists/ssh.txt",
        "Brute-Force / SSH Attacker",
    ),
    (
        "cins-army",
        "https://cinsscore.com/list/ci-badguys.txt",
        "CINS Army Malicious Scanner",
    ),
    (
        "emerging-threats",
        "https://rules.emergingthreats.net/blockrules/compromised-ips.txt",
        "Emerging Threats Compromised IP",
    ),
    (
        "greensnow",
        "https://blocklist.greensnow.co/greensnow.txt",
        "GreenSnow Port Scan / Exploit Source",
    ),
)

_RFC5737_NETS = (
    ipaddress.ip_network("192.0.2.0/24"),
    ipaddress.ip_network("198.51.100.0/24"),
    ipaddress.ip_network("203.0.113.0/24"),
)


def _load_env_file_into_dict(env_path: Path | None) -> dict[str, str]:
    """Safely parse KEY=VALUE pairs from an env file without printing values."""
    parsed: dict[str, str] = {}
    if not env_path or not env_path.exists():
        return parsed
    for raw_line in env_path.read_text(encoding="utf-8", errors="replace").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, val = line.split("=", 1)
        key = key.strip()
        val = val.strip().strip('"').strip("'")
        if key:
            parsed[key] = val
    return parsed


def _is_routable_public_ip(raw: str) -> str | None:
    """Validate IPv4/IPv6 and reject private, loopback, multicast, link-local, or RFC 5737 IPs."""
    candidate = raw.strip()
    if "/" in candidate:
        ip_part, prefix = candidate.split("/", 1)
        if prefix not in ("32", "128"):
            return None
        candidate = ip_part.strip()
    try:
        ip_obj = ipaddress.ip_address(candidate)
    except ValueError:
        return None

    if (
        ip_obj.is_private
        or ip_obj.is_loopback
        or ip_obj.is_multicast
        or ip_obj.is_link_local
        or ip_obj.is_reserved
        or ip_obj.is_unspecified
    ):
        return None

    if isinstance(ip_obj, ipaddress.IPv4Address) and any(
        ip_obj in net for net in _RFC5737_NETS
    ):
        return None

    return str(ip_obj)


def _http_get_bytes(
    url: str,
    *,
    headers: dict[str, str] | None = None,
    timeout: float = 10.0,
) -> bytes | None:
    """Fetch HTTPS URL with size cap and graceful error handling."""
    if not url.lower().startswith("https://"):
        print(f"[Feed] Skipping non-HTTPS URL for safety: {url}")
        return None

    req_headers = {"User-Agent": "SecAlertBench-ThreatFeedPoller/1.0"}
    if headers:
        req_headers.update(headers)

    req = urllib.request.Request(url, headers=req_headers, method="GET")
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            data = resp.read(MAX_FEED_BYTES + 1)
            if len(data) > MAX_FEED_BYTES:
                print(f"[Feed] Warning: response from {url} exceeded {MAX_FEED_BYTES} bytes; truncated.")
                data = data[:MAX_FEED_BYTES]
            return data
    except urllib.error.HTTPError as exc:
        print(f"[Feed] Warning: {url} returned HTTP {exc.code} ({exc.reason}); skipping.")
        return None
    except Exception as exc:
        print(f"[Feed] Warning: failed to fetch {url} ({type(exc).__name__}: {exc}); skipping.")
        return None


def fetch_plain_ip_feed(
    url: str,
    feed_name: str,
    category: str = "Malicious IP Blocklist",
) -> list[dict[str, Any]]:
    """Parse a plain-text IP blocklist feed into normalized IOC dicts."""
    raw = _http_get_bytes(url)
    if raw is None:
        return []

    iocs: list[dict[str, Any]] = []
    for line in raw.decode("utf-8", errors="replace").splitlines():
        cleaned = line.split("#", 1)[0].split(";", 1)[0].strip()
        if not cleaned:
            continue
        token = cleaned.split()[0].rstrip(",")
        ip_str = _is_routable_public_ip(token)
        if not ip_str:
            continue
        iocs.append(
            {
                "indicator": ip_str,
                "indicator_type": "ip",
                "sip": ip_str,
                "feed_name": feed_name,
                "category": category,
                "confidence": 85,
                "tags": ["blocklist", "passive-feed", feed_name],
                "reference": url,
            }
        )
    return iocs


def fetch_json_ioc_feed(url: str, feed_name: str) -> list[dict[str, Any]]:
    """Parse a generic JSON IOC feed into normalized IOC dicts."""
    raw = _http_get_bytes(url)
    if raw is None:
        return []

    try:
        parsed = json.loads(raw.decode("utf-8", errors="replace"))
    except json.JSONDecodeError as exc:
        print(f"[Feed] Warning: invalid JSON from {url}: {exc}")
        return []

    records: list[Any] = []
    if isinstance(parsed, list):
        records = parsed
    elif isinstance(parsed, dict):
        for key in ("data", "indicators", "results", "items"):
            if isinstance(parsed.get(key), list):
                records = parsed[key]
                break

    iocs: list[dict[str, Any]] = []
    for item in records:
        if not isinstance(item, dict):
            continue
        raw_ind = str(
            item.get("ip")
            or item.get("ipAddress")
            or item.get("ip_address")
            or item.get("src_ip")
            or item.get("indicator")
            or item.get("url")
            or ""
        ).strip()
        if not raw_ind:
            continue

        ip_str = _is_routable_public_ip(raw_ind)
        if ip_str is None and not raw_ind.lower().startswith(("http://", "https://")):
            continue

        category = str(
            item.get("category")
            or item.get("malware")
            or item.get("threat_type")
            or item.get("threat")
            or "Threat Feed Indicator"
        ).strip()
        tags = item.get("tags") if isinstance(item.get("tags"), list) else []
        iocs.append(
            {
                "indicator": ip_str or raw_ind[:200],
                "indicator_type": "ip" if ip_str else "url",
                "sip": ip_str or "0.0.0.0",
                "feed_name": str(item.get("source") or feed_name),
                "category": category[:100],
                "confidence": item.get("confidence") or item.get("abuseConfidenceScore") or 80,
                "tags": [str(t)[:40] for t in tags[:6]],
                "first_seen": item.get("first_seen"),
                "last_seen": item.get("last_seen"),
                "reference": str(item.get("reference") or url)[:200],
            }
        )
    return iocs


def fetch_abuseipdb_blacklist(api_key: str, limit: int) -> list[dict[str, Any]]:
    """Optional AbuseIPDB Blacklist adapter (requires ABUSEIPDB_API_KEY)."""
    if not api_key:
        print("[Feed] --use-abuseipdb-blacklist requested but ABUSEIPDB_API_KEY is not set; skipping.")
        return []

    url = f"https://api.abuseipdb.com/api/v2/blacklist?confidenceMinimum=90&limit={max(1, min(limit * 3, 100))}"
    raw = _http_get_bytes(url, headers={"Key": api_key, "Accept": "application/json"})
    if raw is None:
        return []

    try:
        data = json.loads(raw.decode("utf-8", errors="replace")).get("data", [])
    except Exception:
        return []

    iocs: list[dict[str, Any]] = []
    for item in data:
        ip_str = _is_routable_public_ip(str(item.get("ipAddress") or ""))
        if not ip_str:
            continue
        iocs.append(
            {
                "indicator": ip_str,
                "indicator_type": "ip",
                "sip": ip_str,
                "feed_name": "abuseipdb-blacklist",
                "category": "High-Confidence Malicious IP",
                "confidence": int(item.get("abuseConfidenceScore", 90)),
                "tags": ["abuseipdb", "blacklist"],
                "last_seen": item.get("lastReportedAt"),
                "reference": "https://www.abuseipdb.com",
            }
        )
    return iocs


def normalize_ioc_to_ingest_payload(ioc: dict[str, Any]) -> dict[str, Any]:
    """Map an IOC honestly to the POST /api/ingest schema without fabricating HTTP exploits."""
    feed_name = str(ioc.get("feed_name") or "threat-feed")
    category = str(ioc.get("category") or "Malicious Indicator")
    indicator = str(ioc.get("indicator") or "")
    sip = str(ioc.get("sip") or "0.0.0.0")

    meta_summary = {
        "feed_source": feed_name,
        "indicator": indicator,
        "indicator_type": ioc.get("indicator_type", "ip"),
        "category": category,
        "confidence": ioc.get("confidence"),
        "tags": ioc.get("tags", []),
        "first_seen": ioc.get("first_seen"),
        "last_seen": ioc.get("last_seen"),
        "reference": ioc.get("reference"),
    }

    return {
        "payload": {
            "sip": sip,
            "dip": "0.0.0.0",
            "sport": "0",
            "dport": "0",
            "proto": "threat-feed",
            "method": "IOC",
            "host": feed_name,
            "uri": f"[passive-threat-feed] {feed_name}: {category}"[:200],
            "parameter": "",
            "req_header": f"[passive-threat-feed] source={feed_name} indicator={indicator}"[:400],
            "req_body": json.dumps(meta_summary, ensure_ascii=False)[:1024],
            "rsp_status": "0",
            "rsp_header": "",
            "rsp_body": "",
            "xff": "",
            "rule_name": f"Passive Threat Feed IOC: {category}"[:140],
            "attack_type": category[:80],
            "confidence": ioc.get("confidence", 85),
            "intel_feed_name": feed_name,
            "intel_feed_url": str(ioc.get("reference") or ""),
            "intel_fetched_at": datetime.now(timezone.utc).isoformat(),
        },
        "auto_triage": True,
    }


def _dedup_key(ioc: dict[str, Any]) -> str:
    raw = f"{ioc.get('indicator_type', 'ip')}:{ioc.get('indicator', '')}".lower()
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def load_dedup_state(state_path: Path) -> dict[str, dict[str, str]]:
    if not state_path.exists():
        return {}
    try:
        data = json.loads(state_path.read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else {}
    except Exception:
        return {}


def save_dedup_state(state_path: Path, state: dict[str, dict[str, str]]) -> None:
    state_path.parent.mkdir(parents=True, exist_ok=True)
    state_path.write_text(json.dumps(state, indent=2), encoding="utf-8")


def _is_recently_ingested(
    state: dict[str, dict[str, str]], key: str, ttl_hours: float
) -> bool:
    entry = state.get(key)
    if not entry:
        return False
    ts_str = entry.get("last_ingested_at")
    if not ts_str:
        return False
    try:
        last_dt = datetime.fromisoformat(ts_str.replace("Z", "+00:00"))
        return (datetime.now(timezone.utc) - last_dt) < timedelta(hours=ttl_hours)
    except ValueError:
        return False


def post_to_ingest(
    ingest_url: str,
    body_obj: dict[str, Any],
    *,
    api_key: str,
) -> tuple[bool, str]:
    """POST normalized alert to /api/ingest with 1 retry on transient 429/5xx."""
    raw_bytes = json.dumps(body_obj, ensure_ascii=False).encode("utf-8")
    headers = {"Content-Type": "application/json"}
    if api_key:
        headers["X-API-Key"] = api_key

    for attempt in range(2):
        req = urllib.request.Request(ingest_url, data=raw_bytes, headers=headers, method="POST")
        try:
            with urllib.request.urlopen(req, timeout=30.0) as resp:
                resp_data = json.loads(resp.read().decode("utf-8", errors="replace"))
                aid = (resp_data.get("alert") or {}).get("alert_id", "ok")
                verdict = (resp_data.get("triage") or {}).get("verdict", "n/a")
                return True, f"HTTP {resp.status} ({aid} -> {verdict})"
        except urllib.error.HTTPError as exc:
            if exc.code in (429, 500, 502, 503, 504) and attempt == 0:
                time.sleep(2.0)
                continue
            return False, f"HTTP {exc.code}: {exc.reason}"
        except Exception as exc:
            return False, f"{type(exc).__name__}: {exc}"
    return False, "Failed after retry"


def _sample_mock_iocs() -> list[dict[str, Any]]:
    """Built-in offline sample IOCs for --sample-mock --dry-run testing."""
    return [
        {
            "indicator": "45.133.1.92",
            "indicator_type": "ip",
            "sip": "45.133.1.92",
            "feed_name": "sample-mock-feed",
            "category": "Credential Stuffing Scanner",
            "confidence": 92,
            "tags": ["scanner", "mock"],
            "reference": "offline-sample",
        },
        {
            "indicator": "185.220.101.47",
            "indicator_type": "ip",
            "sip": "185.220.101.47",
            "feed_name": "sample-mock-feed",
            "category": "Tor Exit Node Scanner",
            "confidence": 88,
            "tags": ["tor", "mock"],
            "reference": "offline-sample",
        },
    ]


def _subnet_prefix_16(ip_str: str) -> str:
    """Return /16 prefix for IPv4 (or /32 for IPv6) to diversify sampled networks."""
    try:
        ip_obj = ipaddress.ip_address(ip_str)
    except ValueError:
        return ip_str
    if isinstance(ip_obj, ipaddress.IPv4Address):
        parts = str(ip_obj).split(".")
        return f"{parts[0]}.{parts[1]}"
    return ":".join(ip_obj.exploded.split(":")[:2])


def _shuffle_and_diversify_bucket(
    items: list[dict[str, Any]], rng: random.Random
) -> list[dict[str, Any]]:
    """Shuffle IOCs and prioritize unique /16 prefixes first."""
    shuffled = list(items)
    rng.shuffle(shuffled)
    primary: list[dict[str, Any]] = []
    overflow: list[dict[str, Any]] = []
    seen_prefixes: set[str] = set()
    for item in shuffled:
        prefix = _subnet_prefix_16(str(item.get("sip") or item.get("indicator") or ""))
        if prefix not in seen_prefixes:
            seen_prefixes.add(prefix)
            primary.append(item)
        else:
            overflow.append(item)
    return primary + overflow


def _round_robin_merge(buckets: list[list[dict[str, Any]]]) -> list[dict[str, Any]]:
    """Interleave IOCs round-robin across feeds so --limit samples all sources evenly."""
    merged: list[dict[str, Any]] = []
    max_len = max((len(b) for b in buckets), default=0)
    for idx in range(max_len):
        for bucket in buckets:
            if idx < len(bucket):
                merged.append(bucket[idx])
    return merged


def run_poll_pass(args: argparse.Namespace, ingest_key: str, abuse_key: str) -> None:
    rng: random.Random = (
        random.Random(args.seed) if args.seed is not None else random.SystemRandom()
    )
    iocs: list[dict[str, Any]] = []
    if args.global_bundle:
        buckets: list[list[dict[str, Any]]] = []
        for f_name, f_url, f_cat in GLOBAL_FEED_BUNDLE:
            fetched = fetch_plain_ip_feed(f_url, f_name, category=f_cat)
            if fetched:
                buckets.append(_shuffle_and_diversify_bucket(fetched, rng))
        iocs.extend(_round_robin_merge(buckets))
    if args.ip_feed_url:
        fetched = fetch_plain_ip_feed(args.ip_feed_url, args.feed_name or "ip-blocklist")
        iocs.extend(_shuffle_and_diversify_bucket(fetched, rng))
    if args.json_feed_url:
        fetched = fetch_json_ioc_feed(args.json_feed_url, args.feed_name or "json-ioc-feed")
        iocs.extend(_shuffle_and_diversify_bucket(fetched, rng))
    if args.use_abuseipdb_blacklist:
        iocs.extend(fetch_abuseipdb_blacklist(abuse_key, args.limit))
    if args.sample_mock and not iocs:
        iocs.extend(_sample_mock_iocs())

    if not iocs:
        print("[Poller] No indicators fetched in this pass.")
        return

    state = load_dedup_state(args.state_file)
    fresh_unique_subnet: list[tuple[str, dict[str, Any]]] = []
    fresh_same_subnet: list[tuple[str, dict[str, Any]]] = []
    seen_subnets: set[str] = set()
    for ioc in iocs:
        key = _dedup_key(ioc)
        if _is_recently_ingested(state, key, args.dedup_ttl_hours):
            continue
        prefix = _subnet_prefix_16(str(ioc.get("sip") or ioc.get("indicator") or ""))
        if prefix not in seen_subnets:
            seen_subnets.add(prefix)
            fresh_unique_subnet.append((key, ioc))
            if len(fresh_unique_subnet) >= args.limit:
                break
        else:
            fresh_same_subnet.append((key, ioc))

    fresh_iocs = (fresh_unique_subnet + fresh_same_subnet)[: args.limit]

    print(
        f"[Poller] Fetched {len(iocs)} IOCs; {len(fresh_iocs)} new after {args.dedup_ttl_hours}h dedup (limit={args.limit})."
    )

    for idx, (key, ioc) in enumerate(fresh_iocs, start=1):
        ingest_body = normalize_ioc_to_ingest_payload(ioc)
        if args.dry_run:
            print(f"[DRY-RUN {idx}/{len(fresh_iocs)}] {json.dumps(ingest_body, ensure_ascii=False)}")
            continue

        ok, detail = post_to_ingest(args.ingest_url, ingest_body, api_key=ingest_key)
        status_tag = "INGESTED" if ok else "INGEST_ERR"
        print(f"[{status_tag} {idx}/{len(fresh_iocs)}] sip={ioc['sip']} | {detail}")
        if ok:
            state[key] = {
                "indicator_type": str(ioc.get("indicator_type", "ip")),
                "last_ingested_at": datetime.now(timezone.utc).isoformat(),
            }
            save_dedup_state(args.state_file, state)

        if idx < len(fresh_iocs) and args.delay > 0:
            time.sleep(args.delay)


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Passive, quota-aware threat-feed poller for SecAlertBench."
    )
    parser.add_argument(
        "--global-bundle",
        action="store_true",
        help="Poll verified multi-source public IP feeds round-robin (test with --dry-run).",
    )
    parser.add_argument("--ip-feed-url", default="", help="HTTPS URL to plain-text IP blocklist.")
    parser.add_argument("--json-feed-url", default="", help="HTTPS URL to JSON IOC feed.")
    parser.add_argument(
        "--use-abuseipdb-blacklist",
        action="store_true",
        help="Query AbuseIPDB /api/v2/blacklist (requires ABUSEIPDB_API_KEY).",
    )
    parser.add_argument("--feed-name", default="", help="Optional feed attribution label.")
    parser.add_argument(
        "--sample-mock",
        action="store_true",
        help="Use built-in offline sample IOCs when testing without external feeds.",
    )
    parser.add_argument(
        "--ingest-url",
        default=os.getenv("INGEST_URL", "http://127.0.0.1:8000/api/ingest"),
        help="Backend ingest URL (default: http://127.0.0.1:8000/api/ingest).",
    )
    parser.add_argument("--api-key", default="", help="Optional X-API-Key override.")
    parser.add_argument("--env-file", type=Path, default=None, help="Optional .env file path.")
    parser.add_argument("--limit", type=int, default=5, help="Max indicators per pass (default: 5).")
    parser.add_argument("--seed", type=int, default=None, help="Optional PRNG seed for reproducible shuffling (default: SystemRandom).")
    parser.add_argument("--delay", type=float, default=2.0, help="Seconds between POSTs (default: 2.0).")
    parser.add_argument(
        "--dedup-ttl-hours",
        type=float,
        default=24.0,
        help="Dedup TTL in hours (default: 24.0).",
    )
    parser.add_argument("--state-file", type=Path, default=DEFAULT_STATE_PATH)
    parser.add_argument("--dry-run", action="store_true", help="Print normalized payloads without POSTing.")
    parser.add_argument("--once", action="store_true", help="Run a single pass and exit.")
    parser.add_argument("--interval", type=float, default=300.0, help="Loop interval in seconds.")
    return parser.parse_args()


def main() -> None:
    args = parse_args()
    file_env = _load_env_file_into_dict(args.env_file)
    ingest_key = (args.api_key or os.getenv("INGEST_API_KEY") or file_env.get("INGEST_API_KEY") or "").strip()
    abuse_key = (os.getenv("ABUSEIPDB_API_KEY") or file_env.get("ABUSEIPDB_API_KEY") or "").strip()

    if args.once or args.dry_run:
        run_poll_pass(args, ingest_key, abuse_key)
        return

    print(f"[Poller] Starting passive loop every {args.interval}s -> {args.ingest_url}")
    try:
        while True:
            run_poll_pass(args, ingest_key, abuse_key)
            time.sleep(max(5.0, args.interval))
    except KeyboardInterrupt:
        print("\n[Poller] Stopped gracefully.")


if __name__ == "__main__":
    main()

