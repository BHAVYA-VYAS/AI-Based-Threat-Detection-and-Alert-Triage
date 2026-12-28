# SecAlertBench AI Threat Detection & Alert Triage

An open-source, **evidence-grounded SOC alert triage & SOAR platform** built on the [SecAlertBench](https://github.com/Dxsssu/SecAlertBench) dataset (8,322 real-world web/network security alerts).

Instead of trusting raw LLM outputs blindly, this system pairs a fast **XGBoost pre-filter** with **IP Threat Intel enrichment**, a **Gemini structured-output analyst**, and a **deterministic citation verifier + abstention gate** that escalates ungrounded or low-confidence alerts to human analysts.

---

## Architecture (3-Stage Triage + Live SOC Workflow)

```mermaid
flowchart LR
    Ingest["POST /api/ingest\n(Live Webhook / Simulator)"] --> Queue["Alert Queue\n(SecAlertBench + LIVE)"]
    Queue --> S1["Stage 1: XGBoost\nPre-Filter (TF-IDF + OHE)"]
    Queue --> Intel["Threat Intel\n(AbuseIPDB v2 / Local)"]
    S1 --> S2["Stage 2: Gemini Analyst\n(Structured JSON + Citations)"]
    Intel --> S2
    S2 --> S3{"Stage 3: Programmatic\nVerifier & Abstention Gate"}
    S3 -- "Verified & Confident" --> Auto["Auto-Triage Verdict\n(TP / FP)"]
    S3 -- "Hallucination / Low Conf /\nStage Disagreement" --> Esc["human_escalation\n(Abstain)"]
    Auto -- "Verified True Positive\n(LIVE)" --> SOAR["SOAR Engine\n(Discord Embed / Block IP / Ticket)"]
```

---

## Benchmark Results (Held-Out Test Set)

### Stage 1: XGBoost Pre-Filter (`backend/app/ml/metrics.json`)

Evaluated on a stratified **70 / 15 / 15** split (`random_state=42`) of **8,322** SecAlertBench records (`5,826` Non-Attack / `2,496` Attack; `1,249` held-out test alerts):

| Metric | Score |
| --- | --- |
| **Test Precision** | `95.85%` |
| **Test Recall** | `98.67%` |
| **Test F1 Score** | `97.24%` |
| **ROC-AUC** | `0.9988` |
| **False Positive Rate (FPR)** | `1.83%` |
| **Validation F1** | `96.99%` |

Confusion matrix on the 1,249 test alerts: `TN = 858`, `FP = 16`, `FN = 5`, `TP = 370`.

### End-to-End 3-Stage Pipeline (`backend/app/ml/benchmark_results.json`)

Evaluated on a stratified **30-alert** held-out test sample (`fallback_count = 0`):

| Metric | Stage 1 Only | Full 3-Stage Pipeline |
| --- | --- | --- |
| **F1 Score / Selective F1** | `100.0%` | `100.0%` (`22/30` auto-triaged) |
| **Selective Accuracy** | — | `100.0%` |
| **Citation Verification Rate** | — | `96.36%` |
| **Hallucination Rate** | — | `6.67%` (`2` alerts caught by Stage 3) |
| **Abstention Rate** | `0.0%` | `26.67%` (`2` hallucination, `6` disagreement) |
| **Avg End-to-End Latency** | — | `7,769.34 ms` |

---

## Screenshots

> Add screenshots after running your local demo:

- **Alert Queue (`LIVE` ingestion + English display titles):** `docs/screenshots/alert-queue.png`
- **Investigation View (3-Stage Triage, Threat Intel & SOAR):** `docs/screenshots/investigation-view.png`
- **Benchmark Metrics Dashboard:** `docs/screenshots/benchmark-metrics.png`

---

## Environment Configuration

Copy the `.env.example` templates before running locally:

### Backend (`backend/.env.example` → `backend/.env`)

| Variable | Required | Description |
| --- | --- | --- |
| `GEMINI_API_KEY` | Optional (falls back to Stage 1) | Google Gemini API key for Stage 2 LLM Analyst |
| `ABUSEIPDB_API_KEY` | Optional (falls back to `local_intel`) | AbuseIPDB v2 key for live `sip` reputation lookup |
| `SOAR_WEBHOOK_URL` | Optional (logs dry-run if blank) | Discord or generic webhook URL for SOAR alerts |
| `INGEST_API_KEY` | Optional (local dev open if blank) | Shared secret checked via `X-API-Key` on `POST /api/ingest` |
| `ALLOWED_ORIGINS` | Yes | Comma-separated CORS origins (e.g., `http://localhost:3000`) |

### Frontend (`frontend/.env.example` → `frontend/.env.local`)

| Variable | Default | Description |
| --- | --- | --- |
| `NEXT_PUBLIC_API_URL` | `http://localhost:8000` | FastAPI backend base URL |

---

## Local Development & Live Demo

### 1. Clone & Dataset Setup

```bash
git clone <your-repo-url>
cd "AIML PROJECT"
```

See [data/README.md](data/README.md) to clone `SecAlertBench` into `data/SecAlertBench/` (ignored by `.gitignore`).

### 2. Run the Backend (FastAPI)

```bash
cd backend
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
cp .env.example .env
uvicorn app.main:app --reload --port 8000
```

### 3. Run the Frontend (Next.js)

```bash
cd frontend
npm install
cp .env.example .env.local
npm run dev
```

Open `http://localhost:3000`.

### 4. Stream Live Attacks (Demo Mode)

With the backend running, stream real SecAlertBench payloads to `POST /api/ingest`:

```bash
backend/.venv/bin/python scripts/simulate_live_attack.py --count 4 --interval 3.0
```

Enable **Auto-refresh (5s)** in the **Alert Queue** tab to watch `LIVE` alerts appear and auto-triage in real time.

---

## Capturing Real HTTP Traffic

> **Security Warning:** Do **not** expose ports `3000` (frontend) or `8000` (FastAPI backend) directly to the public internet. Only expose the isolated honeypot sensor (port `8080`) behind a reverse proxy or isolated container, and set `INGEST_API_KEY` in `backend/.env` when forwarding across hosts.

### (a) Local Safe Testing (`curl` against port `8080`)

Start the standalone decoy sensor on `127.0.0.1:8080`:

```bash
python3 scripts/live_honeypot_sensor.py --host 127.0.0.1 --port 8080
```

Send a harmless test probe in another terminal:

```bash
curl -i "http://127.0.0.1:8080/wp-login.php?id=1%20UNION%20SELECT%201,2" \
  -H "User-Agent: sqlmap/1.7"
```

### (b) Isolated Docker Container

Build and run the non-root honeypot image (contains zero backend code or API keys):

```bash
docker build -f scripts/honeypot.Dockerfile -t secalertbench-honeypot .
docker run --rm -p 8080:8080 \
  -e INGEST_API_KEY="your-ingest-key" \
  secalertbench-honeypot \
  --ingest-url "http://host.docker.internal:8000/api/ingest" \
  --only-suspicious
```

### (c) Tailing a Real Nginx Access Log

Forward suspicious requests from an existing Nginx/Apache combined access log:

```bash
python3 scripts/log_tail_collector.py \
  --log-file /var/log/nginx/access.log \
  --ingest-url http://127.0.0.1:8000/api/ingest
```

---

## Cloud Deployment

- **Frontend (`frontend/`)**: Deploy to [Vercel](https://vercel.com/) with Root Directory `frontend` and `NEXT_PUBLIC_API_URL` pointing to your backend.
- **Backend (`backend/`)**: Deploy to [Render](https://render.com/) or Railway using `backend/Dockerfile` (Health Check Path: `/health`).
