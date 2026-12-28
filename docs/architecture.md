# SecAlertBench Architecture

## End-to-End 3-Stage Triage & SOAR Pipeline

```mermaid
flowchart LR
    Sensor["Honeypot Sensor (:8080)\n& Log Tail Collector"] -->|"POST /api/ingest\n(X-API-Key)"| Ingest["FastAPI Ingest\n& SQLite Persistence"]
    Demo["Interactive Demo Runner\n(RFC 5737 TEST-NET)"] --> Ingest
    Ingest --> Stage1["Stage 1: XGBoost\nPre-Filter (TF-IDF + OHE)"]
    Ingest --> Intel["AbuseIPDB v2\n/ Demo / Local Intel"]
    Stage1 --> Stage2["Stage 2: Gemini Analyst\n(Structured JSON + Context Rules)"]
    Intel --> Stage2
    Stage2 --> Stage3{"Stage 3: Programmatic\nEvidence Verifier & Gate"}
    Stage3 -->|"Verified & Confident"| Auto["Auto-Triage\n(TP / FP)"]
    Stage3 -->|"Hallucination / Low Conf /\nStage Disagreement"| Esc["human_escalation\n(Abstain)"]
    Auto --> Persist["SQLite data/soc.db\n+ Incident Correlation"]
    Esc --> Persist
    Persist --> SOAR["SOAR Actions\n(Discord Embed / Block IP / OCSF / .md)"]
```

## Module Layout

- `backend/app/main.py`: FastAPI routes, correlation engine, ops KPIs, demo endpoints, and free check.
- `backend/app/db.py`: Additive SQLite persistence (`live_alerts`, `alert_reviews`, `intel_cache`, `soar_audit_logs`, `blocklist`, `copilot_messages`, `context_rules`, `soc_policies`, `demo_runs`).
- `backend/app/ml/`: Stage 1 XGBoost feature extraction (`features.py`) and inference (`classifier.py`).
- `backend/app/enrichment/threat_intel.py`: RFC 5737 demo intel, SQLite cache, AbuseIPDB v2, and local fallback.
- `backend/app/llm/`: Stage 2 structured analyst (`analyst.py`) and follow-up copilot (`copilot.py`).
- `backend/app/verifier/evidence_verifier.py`: Deterministic citation verification & calibrated abstention gate.
- `backend/app/soar/actions.py`: `block_ip`, `send_webhook` (Discord embeds), `escalate_ticket`, and `dry_run` policy enforcement.
- `backend/app/utils/`: English display title mapper (`labels.py`) and deterministic MITRE ATT&CK mapper (`mitre.py`).
- `frontend/src/app/`: Public SaaS & Free Check portal (`/`) and obsidian SOC Console (`/console`).
- `scripts/`: Standalone honeypot sensor (`live_honeypot_sensor.py`), log tail collector (`log_tail_collector.py`), demo simulator, training, and benchmarking.

