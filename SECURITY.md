# Security Policy

## Reporting a Vulnerability

If you discover a security vulnerability in SecAlertBench, please do **not** open a public GitHub issue with exploit details. Instead, contact the maintainer privately via GitHub Security Advisories or direct repository contact.

## Deployment & Exposure Guidelines

- **Never expose ports `3000` (Next.js) or `8000` (FastAPI) directly to the public internet** without reverse-proxy authentication, TLS, and strict `ALLOWED_ORIGINS`.
- Always set `INGEST_API_KEY` in `backend/.env` before accepting `POST /api/ingest` traffic across hosts (`X-API-Key` header verified with constant-time `hmac.compare_digest`).
- Keep `scripts/honeypot.Dockerfile` isolated: it runs as a non-root user with zero backend code, `.env` files, or API keys.

## Inert Payload Policy

- All incoming HTTP payloads, honeypot probes, and SecAlertBench records are treated strictly as untrusted strings.
- Never `eval()`, `exec()`, template-render, or shell-out attacker-controlled fields (`uri`, `parameter`, `req_body`, `req_header`).
- Generated defense rules (`Nginx`, `ModSecurity`, `Sigma`) sanitize and escape all fields as inert text.

## Secret-Rotation Checklist

If a `.env` file or API key is ever exposed:
1. Rotate `GEMINI_API_KEY` in Google AI Studio.
2. Rotate `ABUSEIPDB_API_KEY` in AbuseIPDB.
3. Regenerate `SOAR_WEBHOOK_URL` in Discord/Slack and revoke the old webhook.
4. Rotate `INGEST_API_KEY` on both the backend and any deployed honeypot/log collectors.
5. Verify `git ls-files | grep -E '\.env|data/.*\.db'` returns nothing.

