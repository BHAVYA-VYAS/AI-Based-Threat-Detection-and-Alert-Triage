"""Real web server access log tail collector (Nginx/Apache combined or JSONL).

Tails an access log file, extracts HTTP telemetry, tags suspicious probes
using `sensor_common.classify_http_probe`, and forwards them to POST /api/ingest.

Usage:
    python3 scripts/log_tail_collector.py --log-file /var/log/nginx/access.log
"""

from __future__ import annotations

import argparse
import json
import os
import re
import time
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from sensor_common import IngestRateLimiter, classify_http_probe, forward_to_ingest

# Standard Nginx / Apache combined log format
COMBINED_LOG_RE = re.compile(
    r'^(?P<sip>\S+)\s+\S+\s+\S+\s+\[(?P<time>[^\]]+)\]\s+'
    r'"(?P<method>[A-Z]+)\s+(?P<path>\S+)\s+[^"]+"\s+'
    r'(?P<status>\d{3})\s+\S+\s+"(?P<referer>[^"]*)"\s+"(?P<ua>[^"]*)"'
)


def parse_log_line(line: str) -> dict[str, Any] | None:
    """Parse a JSONL record or Nginx/Apache combined log line into SecAlertBench fields."""
    stripped = line.strip()
    if not stripped:
        return None

    if stripped.startswith("{"):
        try:
            obj = json.loads(stripped)
            if isinstance(obj, dict):
                return obj
        except json.JSONDecodeError:
            return None

    match = COMBINED_LOG_RE.match(stripped)
    if not match:
        return None

    sip = match.group("sip")
    method = match.group("method")
    raw_path = match.group("path")
    status = match.group("status")
    referer = match.group("referer")
    ua = match.group("ua")

    parsed = urlsplit(raw_path)
    uri = parsed.path or "/"
    parameter = parsed.query or ""
    req_header = f"{method} {raw_path} HTTP/1.1\r\nUser-Agent: {ua}\r\nReferer: {referer}"

    rule_name, attack_type, _ = classify_http_probe(
        uri=uri,
        parameter=parameter,
        req_header=req_header,
        user_agent=ua,
    )

    return {
        "sip": sip,
        "dip": "0.0.0.0",
        "sport": "0",
        "dport": "80",
        "proto": "http",
        "method": method,
        "host": "",
        "uri": uri,
        "parameter": parameter,
        "req_header": req_header,
        "req_body": "",
        "rsp_status": status,
        "rsp_header": f"HTTP/1.1 {status}",
        "rsp_body": "",
        "xff": "",
        "rule_name": rule_name,
        "attack_type": attack_type,
        "_is_suspicious": rule_name != "Unclassified HTTP Probe",
    }


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Tail Nginx/Apache/JSONL logs to /api/ingest.")
    parser.add_argument("--log-file", required=True, type=Path, help="Path to access log file.")
    parser.add_argument(
        "--ingest-url",
        default="http://127.0.0.1:8000/api/ingest",
        help="Backend ingest endpoint URL.",
    )
    parser.add_argument(
        "--api-key",
        default=os.getenv("INGEST_API_KEY", ""),
        help="Optional X-API-Key (defaults to INGEST_API_KEY env var).",
    )
    parser.add_argument(
        "--send-all",
        action="store_true",
        help="Forward all parsed log lines instead of only suspicious ones.",
    )
    parser.add_argument(
        "--from-start",
        action="store_true",
        help="Read existing lines from start of file before tailing.",
    )
    parser.add_argument("--max-per-ip", type=int, default=5, help="Max alerts per IP per 60s.")
    return parser.parse_args()


def main() -> None:
    args = parse_args()
    if not args.log_file.exists():
        raise FileNotFoundError(f"Log file not found: {args.log_file}")

    limiter = IngestRateLimiter(max_per_ip=args.max_per_ip)
    print(f"[Log Tail] Watching {args.log_file} -> {args.ingest_url}")

    with args.log_file.open("r", encoding="utf-8", errors="replace") as f:
        if not args.from_start:
            f.seek(0, os.SEEK_END)

        try:
            while True:
                line = f.readline()
                if not line:
                    time.sleep(0.5)
                    continue

                record = parse_log_line(line)
                if not record:
                    continue

                is_suspicious = bool(record.pop("_is_suspicious", True))
                if not args.send_all and not is_suspicious:
                    continue

                sip = str(record.get("sip", "unknown"))
                method = str(record.get("method", "GET"))
                uri = str(record.get("uri", "/"))
                rule_name = str(record.get("rule_name", "Unclassified HTTP Probe"))

                if not limiter.allow(sip, method, uri, rule_name):
                    continue

                ok, detail = forward_to_ingest(
                    args.ingest_url,
                    record,
                    api_key=args.api_key.strip(),
                    auto_triage=True,
                )
                status = "FORWARDED" if ok else "INGEST_ERR"
                print(f"[{status}] sip={sip} {method} {uri} | {rule_name} ({detail})")
        except KeyboardInterrupt:
            print("\n[Log Tail] Stopped.")


if __name__ == "__main__":
    main()

