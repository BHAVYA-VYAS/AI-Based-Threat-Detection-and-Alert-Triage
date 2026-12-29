# SecAlertBench AI Threat Detection & Alert Triage

![Python](https://img.shields.io/badge/Python-3.12-3776AB?logo=python&logoColor=white)
![FastAPI](https://img.shields.io/badge/FastAPI-0.115+-009688?logo=fastapi&logoColor=white)
![Next.js](https://img.shields.io/badge/Next.js-15-000000?logo=nextdotjs&logoColor=white)
![Docker](https://img.shields.io/badge/Docker-Compose-2496ED?logo=docker&logoColor=white)
![License](https://img.shields.io/badge/License-MIT-green)
![CI](https://img.shields.io/github/actions/workflow/status/BHAVYA-VYAS/AI-Based-Threat-Detection-and-Alert-Triage/ci.yml?label=CI)

An open-source, **evidence-grounded AI SOC triage & SOAR platform** built on the [SecAlertBench](https://github.com/Dxsssu/SecAlertBench) dataset (8,322 real-world security alerts). It pairs a fast **XGBoost pre-filter** with **IP Threat Intel enrichment**, a **Gemini structured-output analyst**, and a **deterministic citation verifier + abstention gate** that escalates ungrounded or ambiguous alerts to human analysts.

---

## Screenshots

> Add your captures under `docs/screenshots/` before publishing:

- **SaaS Portal & Free IP/Payload Check (`/`):** `docs/screenshots/portal-home.png`
- **Alert Queue (`/console`):** `docs/screenshots/alert-queue.png`
- **Correlated Incidents & Attack Graph (`/console`):** `docs/screenshots/incidents-graph.png`
- **Investigation View & Trace Bar (`/console`):** `docs/screenshots/investigation-view.png`

---

## Architecture

```mermaid
flowchart LR
    Sensor["Honeypot Sensor (:8080)\n& Log Collector"] -->|"POST /api/ingest"| Ingest["FastAPI + SQLite\n(data/soc.db)"]
    Ingest --> S1["Stage 1: XGBoost\nPre-Filter"]
    Ingest --> Intel["Threat Intel\n(AbuseIPDB v2 / Local)"]
    S1 --> S2["Stage 2: Gemini Analyst\n(Structured Citations)"]
    Intel --> S2
    S2 --> S3{"Stage 3: Evidence\nVerifier & Gate"}
    S3 -->|"Verified & Confident"| Auto["Auto-Triage\n(TP / FP)"]
    S3 -->|"Hallucination / Low Conf /\nDisagreement"| Esc["human_escalation"]
    Auto --> SOAR["SOAR & Exports\n(Discord / Block IP / OCSF / .md)"]
```

See [docs/architecture.md](docs/architecture.md) for the full module breakdown.

---

## Core Features

- **3-Stage Grounded Triage**: Stage 1 XGBoost (`TF-IDF` + `OneHotEncoder`), Stage 2 Gemini structured JSON with analyst context rules, and Stage 3 programmatic substring verification + calibrated abstention gate.
- **Public SaaS Portal & Free Check (`/`)**: Interactive IP & payload scanner (`POST /api/free-check`) that runs read-only without writing to `data/soc.db` or firing webhooks.
- **Obsidian SOC Console (`/console`)**:
  - **Alert Queue**: Defaults to `Real Only` (passive external IOCs) with `REAL | PHISH | DEMO | BENCH` counts, local `Time ↓ / Name / Severity` sorting, SLA countdowns (15m/60m/4h), `MTTC` & ops KPIs, and `j`/`k` + `Enter` keyboard triage.
  - **Auto-Ingest Scheduler**: Quota-bounded in-console poller (`5m–60m`, `3–10` IPs, `24H CAP` `60/150/300/Unlimited`, `402/429` circuit-breakers, `DISCORD: DRY RUN` awareness).
  - **Investigation & History Archive**: Immutable `investigation_snapshots` archive, `Mark Investigated → History`, `Re-investigate` with `Previous Investigations (N)` comparison, per-stage trace bar, **Ask AI** copilot, `OCSF JSON`, inert defense rules, and `.md` export.
  - **Privacy-First Phishing Analyser**: 100% browser-side email header/URL/BEC parser (zero uploads on `Analyse Email`, defanged URLs, zero SSRF) with optional explicit escalation (`POST /api/phishing/escalate`) for public-IP AbuseIPDB enrichment.
  - **Threat Intel & Visual Playbooks**: Source IP reputation table, top targeted endpoints, and a Torq-style horizontal playbook canvas bound to persisted SQLite policies.
  - **Interactive Demo Runner & `Ctrl+K` Palette**: 3 safe RFC 5737 demo scenarios with a non-blocking progress dock and one-click `Clear Demo Data`.
- **Real HTTP Traffic Ingestion**: Isolated non-root honeypot sensor (`scripts/live_honeypot_sensor.py`) and Nginx/Apache log tail collector (`scripts/log_tail_collector.py`).

---

## Data Transparency

| Badge / ID | Source & Purpose | Provenance & Handling |
| --- | --- | --- |
| **`REAL` / `LIVE`** (`LIVE-xxxx`) | Passive external threat-feed IOCs (Feodo Tracker, AbuseIPDB, CINS Army, Emerging Threats, GreenSnow) & live honeypot captures | Enriched with AbuseIPDB v2 (`countryCode`, `isp`, `domain`, `usageType`, `totalReports`), sanitized `raw_intel_json`, and external `https://www.abuseipdb.com/check/<ip>` verification links. No fabricated HTTP exploit payloads for passive IOCs. |
| **`BENCH`** (`SAB-xxxx`) | Static offline labeled dataset (`secalertbench.json`) kept strictly for reproducible ML evaluation and `Benchmark Metrics` | Excluded from the default `REAL ONLY` queue view in `/console`; toggle `Real Only` off to inspect benchmark samples. |
| **`DEMO`** (`LIVE-xxxx` demo) | Simulated RFC 5737 HTTP walkthrough alerts triggered via `Launch Demo` | Tagged `is_demo=1`, excluded from `REAL ONLY`, and removable anytime with `Clear Demo Data`. |

> **Note:** Stage 2 verdicts, confidence scores, and analyst explanations are AI-generated triage narratives grounded on those raw input records and verified programmatically by Stage 3 before any automated action.

---

## Benchmark Results (Recorded Evaluation)

### Stage 1 XGBoost Pre-Filter (`backend/app/ml/metrics.json`)

Evaluated on a stratified **70 / 15 / 15** split (`random_state=42`) of **8,322** SecAlertBench records (`5,826` Non-Attack / `2,496` Attack; `1,249` test alerts):

| Metric | Score |
| --- | --- |
| **Test Precision** | `95.85%` |
| **Test Recall** | `98.67%` |
| **Test F1 Score** | `97.24%` |
| **ROC-AUC** | `0.9988` |
| **False Positive Rate (FPR)** | `1.83%` |
| **Validation F1** | `96.99%` |

### End-to-End 3-Stage Pipeline (`backend/app/ml/benchmark_results.json`)

Evaluated on a stratified **30-alert** held-out test sample (`model_used: gemini-3.5-flash-lite`, `fallback_count: 0`):

| Metric | Stage 1 Only | Full 3-Stage Pipeline |
| --- | --- | --- |
| **F1 / Selective F1** | `100.0%` | `100.0%` (`22/30` auto-triaged) |
| **Selective Accuracy** | — | `100.0%` |
| **Citation Verification Rate** | — | `96.36%` |
| **Hallucination Rate** | — | `6.67%` (`2` caught by Stage 3) |
| **Abstention Rate** | `0.0%` | `26.67%` (`2` hallucination, `6` disagreement) |
| **Avg End-to-End Latency** | — | `7,769.34 ms` |

---

## Quick Start

### 1. Docker Compose (Recommended)

```bash
cp backend/.env.example backend/.env
cp frontend/.env.example frontend/.env.local
docker compose up --build
# Optional: include the isolated HTTP honeypot sensor on 127.0.0.1:8080
docker compose --profile honeypot up --build
```

### 2. Local Development

```bash
# Backend (run directly from backend/ or via `make dev-backend`)
cd backend
python3 -m venv .venv
.venv/bin/pip install -r requirements.txt
cp .env.example .env
.venv/bin/uvicorn app.main:app --reload --host 127.0.0.1 --port 8000

# Frontend (separate terminal)
cd frontend && npm install && cp .env.example .env.local
npm run dev
```

### 3. Isolated Honeypot Sensor & Log Tail

```bash
make sensor
# Test with a harmless local probe:
curl -i "http://127.0.0.1:8080/wp-login.php?id=1%20UNION%20SELECT%201,2" -H "User-Agent: sqlmap/1.7"
```

### 4. Passive Threat-Feed Poller (Path 3)

Pull real public malicious IOCs (without scanning or connecting to them) and deduplicate via `data/threat_feed_state.json`:

```bash
# Always test with --dry-run first (no POSTs, no state file writes)
make feed-dry-run

# Ingest up to 5 new indicators into POST /api/ingest
make feed-once

# Poll diverse multi-source global feeds round-robin (10 indicators)
make feed-global
```

- **Note on public feeds**: Public blocklist URLs and availability can change over time; always verify with `--dry-run` (`python3 scripts/threat_feed_poller.py --global-bundle --dry-run --limit 10`) before scheduling.

- **How it differs from HTTP honeypot captures**: Passive feeds supply real public attacker IPs and AbuseIPDB enrichment, but do **not** contain raw HTTP request payloads—fields like `uri` and `req_header` carry transparent `[passive-threat-feed]` metadata labels instead of fabricated exploit strings.
- **Tip**: Keep Discord SOAR in `DRY RUN` mode in `/console` (`Policy & Memory`) during initial feed testing.

---

## API Reference (`backend/app/main.py`)

| Method | Endpoint | Purpose |
| --- | --- | --- |
| `GET` | `/health` | Liveness & model/dataset readiness probe |
| `GET` | `/api/alerts` | List persisted `LIVE`/`DEMO` + SecAlertBench alerts |
| `PATCH` | `/api/alerts/{alert_id}/review` | Update case status & analyst TP/FP feedback |
| `GET` / `POST` | `/api/alerts/{alert_id}/ask` | Follow-up Case Copilot Q&A history & prompt |
| `POST` | `/api/triage` | Run full 3-stage triage + Threat Intel + timings |
| `POST` | `/api/ingest` | Ingest live alert (`X-API-Key` if `INGEST_API_KEY` set) |
| `GET` | `/api/incidents` | Correlated `sip` incidents (`INC-xxxx`) |
| `GET` | `/api/ops/kpis` | Live `avg_mttc_seconds`, `open_incidents`, `auto_triaged_pct` |
| `GET` | `/api/metrics` | Stage 1 & 3-stage benchmark metrics |
| `POST` | `/api/free-check` | Read-only IP & payload check (no DB/webhook writes) |
| `GET` | `/api/threat-intel/summary` | Aggregated source IPs, top URIs, and protocols |
| `POST` / `GET` | `/api/soar/execute`, `/api/soar/logs` | Execute SOAR playbooks & read audit log/blocklist |
| `GET` / `POST` / `PATCH` / `DELETE` | `/api/context-rules` | Manage persistent AI context rules |
| `GET` / `PATCH` | `/api/policies` | Read/update SOAR autonomy policies |
| `GET` / `POST` / `DELETE` | `/api/demo/*` | Scenarios, start/replay, status, stop, reset (`is_demo=1`) |
| `GET` / `POST` | `/api/auto-ingest/*` | Quota-bounded global threat-feed scheduler (`status`, `start`, `stop`, `run-now`) |
| `GET` / `POST` | `/api/alerts/{id}/investigations`, `/reinvestigate` | Archived investigation snapshots & non-destructive re-investigation |
| `POST` | `/api/phishing/escalate` | Explicit Phishing Analyser escalation with `is_global` IP enrichment |

---

## Safety & Responsible Use

- **Localhost Binding**: Keep ports `3000` (Next.js) and `8000` (FastAPI) bound to `127.0.0.1` or behind TLS + authentication; never expose them directly to the internet.
- **RFC 5737 Demo IPs**: Built-in demo scenarios use only documentation IPs (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`) and `127.0.0.1`.
- **`.env` Hygiene**: Never commit `.env`, `.env.local`, `data/*.db`, or `*.joblib`. See [SECURITY.md](SECURITY.md) for secret-rotation steps.
