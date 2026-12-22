# AI-Based Threat Detection & Alert Triage

An open-source, evidence-grounded SOC alert triage web application built on the [SecAlertBench](https://github.com/Dxsssu/SecAlertBench) dataset.

## Architecture (3-Stage Pipeline)

1. **Stage 1 — ML Pre-Filter (`backend/app/ml/`)**: Fast XGBoost triage classifier to filter obvious benign noise and prioritize high-risk alerts.
2. **Stage 2 — Evidence-Grounded LLM Analyst (`backend/app/llm/`)**: Generates structured verdicts and explanations that cite exact fields/values from the raw alert payload.
3. **Stage 3 — Programmatic Verifier & Abstention Gate (`backend/app/verifier/`)**: Validates every cited evidence span against the input alert and abstains (`escalate_to_human`) when citations fail verification.

## Monorepo Structure

```text
.
├── frontend/          # Next.js (App Router, TypeScript, Tailwind CSS)
├── backend/           # FastAPI (Python) + modular ml/, llm/, verifier/ packages
├── data/              # Kept empty in Git; see data/README.md for local dataset setup
├── scripts/           # Standalone data exploration and benchmarking scripts
├── .gitignore
└── README.md
```

---

## Local Development Setup

### 1. Clone the Repository

```bash
git clone <your-repo-url>
cd "AIML PROJECT"
```

### 2. Download SecAlertBench Locally (Optional for Mock Mode)

See [data/README.md](data/README.md) for instructions on cloning `SecAlertBench` into `data/SecAlertBench/`.

### 3. Run the Backend (FastAPI)

```bash
cd backend
python3 -m venv .venv
source .venv/bin/activate        # Windows: .venv\Scripts\activate
pip install -r requirements.txt
cp .env.example .env             # Add your GEMINI_API_KEY when ready
uvicorn app.main:app --reload --port 8000
```

Verify it is running:
- Health check: `http://localhost:8000/health`
- Interactive API docs: `http://localhost:8000/docs`

### 4. Run the Frontend (Next.js)

In a separate terminal:

```bash
cd frontend
npm install
cp .env.example .env.local       # Defaults NEXT_PUBLIC_API_URL=http://localhost:8000
npm run dev
```

Open `http://localhost:3000` in your browser.

---

## Parallel Team Workflow

- **Frontend team**: Work inside `frontend/` (tabs: Alert Queue, Investigation View, Benchmark Metrics).
- **ML team**: Work inside `backend/app/ml/` (Stage 1 feature extraction & XGBoost pre-filter).
- **LLM & Verifier team**: Work inside `backend/app/llm/` and `backend/app/verifier/` (Stage 2 prompting & Stage 3 citation verification).
- Never commit `.env`, `.env.local`, `.venv/`, `node_modules/`, `*.pkl`, `*.joblib`, or `data/SecAlertBench/`.

---

## Free Cloud Deployment

### Deploy `frontend/` to Vercel

1. Import this GitHub repository in [Vercel](https://vercel.com/).
2. Set **Root Directory** to `frontend`.
3. Add environment variable:
   - `NEXT_PUBLIC_API_URL` = `https://<your-backend-service>.onrender.com`
4. Deploy.

### Deploy `backend/` to Render

1. Create a new **Web Service** in [Render](https://render.com/) connected to this repository.
2. Set **Root Directory** to `backend` and **Runtime** to **Docker** (uses `backend/Dockerfile`).
3. Add environment variables:
   - `ALLOWED_ORIGINS` = `https://<your-vercel-app>.vercel.app,http://localhost:3000`
   - `GEMINI_API_KEY` = `<your-api-key>`
4. Set Health Check Path to `/health` and deploy.

