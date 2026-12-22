"""Standalone benchmarking harness for evaluating the 3-stage triage pipeline.

Stages evaluated once implemented:
1. Stage 1: XGBoost pre-filter (`backend/app/ml/`)
2. Stage 2: Evidence-grounded LLM analyst (`backend/app/llm/`)
3. Stage 3: Programmatic evidence verifier & abstention gate (`backend/app/verifier/`)

Usage:
    python3 scripts/benchmark_pipeline.py --limit 50
"""

from __future__ import annotations

import argparse
from pathlib import Path


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Benchmark SecAlertBench triage pipeline.")
    parser.add_argument(
        "--dataset",
        type=Path,
        default=Path(__file__).resolve().parent.parent
        / "data"
        / "SecAlertBench"
        / "0x02. Processed SecAlertBench Dataset"
        / "secalertbench.json",
        help="Path to local secalertbench.json",
    )
    parser.add_argument("--limit", type=int, default=50, help="Max alerts to evaluate.")
    return parser.parse_args()


def main() -> None:
    args = parse_args()
    print(f"[Benchmark] Target dataset: {args.dataset}")
    print(f"[Benchmark] Sample limit:   {args.limit}")
    print("[Benchmark] Pipeline stages are currently scaffolded as placeholders.")
    print("            Implement Stage 1-3 modules in backend/app/ before running metrics.")


if __name__ == "__main__":
    main()

