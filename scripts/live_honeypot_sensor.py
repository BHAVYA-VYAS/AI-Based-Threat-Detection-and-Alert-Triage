"""Standalone, isolated HTTP honeypot decoy sensor for real-time SOC ingestion.

SECURITY NOTES:
- Never executes, templates, or evaluates incoming request data.
- Never reads local files or .env from disk; serves only static decoy responses.
- Runs completely isolated from backend/ code and API keys.

Usage:
    python3 scripts/live_honeypot_sensor.py --host 127.0.0.1 --port 8080
"""

from __future__ import annotations

import argparse
import json
import os
import queue
import threading
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from sensor_common import IngestRateLimiter, classify_http_probe, forward_to_ingest

MAX_REQ_BODY_BYTES = 4096
MAX_RSP_BODY_BYTES = 2048

_LOGIN_HTML = (
    "<!doctype html><html><head><title>Corporate SSO Portal</title></head>"
    "<body><h1>Internal Identity Gateway</h1>"
    "<form method='POST' action='/api/login'>"
    "<input name='username' placeholder='Username' />"
    "<input name='password' type='password' placeholder='Password' />"
    "<button type='submit'>Sign In</button></form></body></html>"
)

_DECOY_RESPONSES: dict[str, tuple[int, str, str]] = {
    "/": (200, "text/html; charset=utf-8", _LOGIN_HTML),
    "/wp-login.php": (200, "text/html; charset=utf-8", _LOGIN_HTML),
    "/admin": (401, "application/json", '{"error":"Authentication required"}'),
    "/phpmyadmin": (403, "application/json", '{"error":"Access denied"}'),
    "/actuator/env": (401, "application/json", '{"error":"Unauthorized"}'),
    "/api/login": (401, "application/json", '{"status":"invalid_credentials"}'),
    "/.env": (404, "application/json", '{"error":"Resource not found"}'),
}


def _select_decoy(path: str) -> tuple[int, str, str]:
    normalized = path.split("?", 1)[0].rstrip("/") or "/"
    return _DECOY_RESPONSES.get(
        normalized,
        (404, "application/json", '{"error":"Endpoint not found"}'),
    )


class SensorConfig:
    def __init__(
        self,
        *,
        host: str,
        port: int,
        ingest_url: str,
        api_key: str,
        only_suspicious: bool,
        max_per_ip: int,
        trust_proxy: bool,
        log_file: str,
    ) -> None:
        self.host = host
        self.port = port
        self.ingest_url = ingest_url
        self.api_key = api_key
        self.only_suspicious = only_suspicious
        self.trust_proxy = trust_proxy
        self.log_file = log_file
        self.rate_limiter = IngestRateLimiter(max_per_ip=max_per_ip)
        self.queue: queue.Queue[dict[str, Any]] = queue.Queue(maxsize=500)
        self._log_lock = threading.Lock()


def _write_jsonl(log_file: str, lock: threading.Lock, record: dict[str, Any]) -> None:
    if not log_file:
        return
    try:
        path = Path(log_file)
        path.parent.mkdir(parents=True, exist_ok=True)
        line = json.dumps(
            {"captured_at": datetime.now(timezone.utc).isoformat(), **record},
            ensure_ascii=False,
        )
        with lock:
            with path.open("a", encoding="utf-8") as f:
                f.write(line + "\n")
    except Exception as exc:
        print(f"[Sensor] Warning: could not write log file {log_file}: {exc}")


def _start_forwarder_worker(cfg: SensorConfig) -> threading.Thread:
    def _worker() -> None:
        while True:
            payload = cfg.queue.get()
            try:
                ok, detail = forward_to_ingest(
                    cfg.ingest_url,
                    payload,
                    api_key=cfg.api_key,
                    auto_triage=True,
                    timeout=30.0,
                )
                status = "FORWARDED" if ok else "INGEST_ERR"
                print(
                    f"[{status}] sip={payload['sip']} {payload['method']} {payload['uri']} "
                    f"| rule={payload['rule_name']} ({detail})"
                )
            finally:
                cfg.queue.task_done()

    t = threading.Thread(target=_worker, daemon=True, name="honeypot-forwarder")
    t.start()
    return t


def make_handler(cfg: SensorConfig) -> type[BaseHTTPRequestHandler]:
    class HoneypotHandler(BaseHTTPRequestHandler):
        server_version = "nginx/1.24.0"
        sys_version = ""

        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            # Suppress noisy default stderr logging; structured logs printed by worker
            return

        def _handle_any(self, method: str) -> None:
            content_len = 0
            try:
                content_len = max(0, min(int(self.headers.get("Content-Length", "0")), MAX_REQ_BODY_BYTES))
            except ValueError:
                content_len = 0

            raw_body = self.rfile.read(content_len) if content_len > 0 else b""
            req_body = raw_body.decode("utf-8", errors="replace")[:MAX_REQ_BODY_BYTES]

            parsed = urlsplit(self.path)
            uri = parsed.path or "/"
            parameter = parsed.query or ""

            xff = self.headers.get("X-Forwarded-For", "").strip()
            cf_ip = self.headers.get("CF-Connecting-IP", "").strip()
            peer_ip, peer_port = self.client_address[0], self.client_address[1]

            if cfg.trust_proxy:
                sip = cf_ip or (xff.split(",")[0].strip() if xff else "") or peer_ip
            else:
                sip = peer_ip

            req_header_lines = [f"{method} {self.path} HTTP/1.1"]
            for k, v in self.headers.items():
                req_header_lines.append(f"{k}: {v}")
            req_header = "\r\n".join(req_header_lines)[:MAX_REQ_BODY_BYTES]

            status_code, content_type, rsp_body_full = _select_decoy(uri)
            rsp_body = "" if method == "HEAD" else rsp_body_full[:MAX_RSP_BODY_BYTES]

            self.send_response(status_code)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(rsp_body_full.encode("utf-8"))))
            self.end_headers()
            if method != "HEAD":
                self.wfile.write(rsp_body_full.encode("utf-8"))

            rsp_header = (
                f"HTTP/1.1 {status_code}\r\n"
                f"Server: {self.server_version}\r\n"
                f"Content-Type: {content_type}"
            )

            user_agent = self.headers.get("User-Agent", "")
            rule_name, attack_type, is_suspicious = classify_http_probe(
                uri=uri,
                parameter=parameter,
                req_body=req_body,
                req_header=req_header,
                user_agent=user_agent,
            )

            record: dict[str, Any] = {
                "sip": sip,
                "dip": cfg.host,
                "sport": str(peer_port),
                "dport": str(cfg.port),
                "proto": "http",
                "method": method,
                "host": self.headers.get("Host", f"{cfg.host}:{cfg.port}"),
                "uri": uri,
                "parameter": parameter,
                "req_header": req_header,
                "req_body": req_body,
                "rsp_status": str(status_code),
                "rsp_header": rsp_header,
                "rsp_body": rsp_body,
                "xff": xff,
                "rule_name": rule_name,
                "attack_type": attack_type,
            }

            _write_jsonl(cfg.log_file, cfg._log_lock, record)

            if cfg.only_suspicious and not is_suspicious:
                return

            if not cfg.rate_limiter.allow(sip, method, uri, rule_name):
                return

            try:
                cfg.queue.put_nowait(record)
            except queue.Full:
                print(f"[Sensor] Forward queue full; dropped event from {sip}")

        def do_GET(self) -> None:
            self._handle_any("GET")

        def do_POST(self) -> None:
            self._handle_any("POST")

        def do_PUT(self) -> None:
            self._handle_any("PUT")

        def do_HEAD(self) -> None:
            self._handle_any("HEAD")

        def do_OPTIONS(self) -> None:
            self._handle_any("OPTIONS")

        def do_DELETE(self) -> None:
            self._handle_any("DELETE")

    return HoneypotHandler


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Isolated HTTP honeypot sensor for SecAlertBench.")
    parser.add_argument("--host", default="127.0.0.1", help="Bind address (default: 127.0.0.1).")
    parser.add_argument("--port", type=int, default=8080, help="Listen port (default: 8080).")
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
        "--only-suspicious",
        action="store_true",
        help="Forward only requests matching heuristic probe patterns.",
    )
    parser.add_argument(
        "--send-all",
        action="store_true",
        help="Forward all HTTP requests (default unless --only-suspicious is set).",
    )
    parser.add_argument(
        "--max-per-ip",
        type=int,
        default=5,
        help="Max forwarded alerts per source IP per 60s window (default: 5).",
    )
    parser.add_argument(
        "--trust-proxy",
        action="store_true",
        help="Read CF-Connecting-IP / X-Forwarded-For for source IP.",
    )
    parser.add_argument(
        "--log-file",
        default="data/honeypot_events.jsonl",
        help="Optional JSONL log path (pass '' to disable).",
    )
    return parser.parse_args()


def main() -> None:
    args = parse_args()
    only_suspicious = bool(args.only_suspicious and not args.send_all)

    cfg = SensorConfig(
        host=args.host,
        port=args.port,
        ingest_url=args.ingest_url,
        api_key=args.api_key.strip(),
        only_suspicious=only_suspicious,
        max_per_ip=args.max_per_ip,
        trust_proxy=args.trust_proxy,
        log_file=args.log_file,
    )
    _start_forwarder_worker(cfg)

    server = ThreadingHTTPServer((cfg.host, cfg.port), make_handler(cfg))
    print(
        f"[Honeypot Sensor] Listening on http://{cfg.host}:{cfg.port} -> {cfg.ingest_url} "
        f"(only_suspicious={cfg.only_suspicious}, max_per_ip={args.max_per_ip}/60s)"
    )
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\n[Honeypot Sensor] Shutting down.")
        server.server_close()


if __name__ == "__main__":
    main()

