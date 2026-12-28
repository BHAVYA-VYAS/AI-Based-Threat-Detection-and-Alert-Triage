# Contributing to SecAlertBench

Thank you for contributing! Please follow these guidelines to keep the monorepo clean and reproducible.

## Local Development Setup

1. Copy environment templates (never commit `.env` or `.env.local`):
   ```bash
   cp backend/.env.example backend/.env
   cp frontend/.env.example frontend/.env.local
   ```
2. Set up the Python virtual environment and install dependencies:
   ```bash
   cd backend
   python3 -m venv .venv
   .venv/bin/pip install -r requirements.txt
   ```
3. Install frontend dependencies:
   ```bash
   cd frontend
   npm install
   ```
4. Run both servers (or use `make dev-backend` and `make dev-frontend`).

## Branch & PR Workflow

- Create a focused feature branch from `main` (e.g., `feat/mitre-rule`, `fix/verifier-edge-case`).
- Keep changes scoped; do not commit `.env`, `data/*.db`, `*.joblib`, `*.pkl`, or `data/SecAlertBench/`.
- Use additive SQLite migrations (`CREATE TABLE IF NOT EXISTS` / `PRAGMA table_info` + `ALTER TABLE`) in `backend/app/db.py`.

## Pre-PR Verification Checks

Run both checks before opening a Pull Request:

```bash
make check
# Equivalent to:
# python3 -m py_compile $(find backend/app scripts -name '*.py')
# cd frontend && npx tsc --noEmit
```

