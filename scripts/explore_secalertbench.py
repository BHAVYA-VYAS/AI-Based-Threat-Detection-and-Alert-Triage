"""Standalone script to inspect the local SecAlertBench dataset.

Usage:
    python3 scripts/explore_secalertbench.py
"""

from __future__ import annotations

import json
from collections import Counter
from pathlib import Path

DEFAULT_DATASET_PATH = (
    Path(__file__).resolve().parent.parent
    / "data"
    / "SecAlertBench"
    / "0x02. Processed SecAlertBench Dataset"
    / "secalertbench.json"
)


def main(dataset_path: Path = DEFAULT_DATASET_PATH) -> None:
    if not dataset_path.exists():
        print(f"[ERROR] Dataset not found at: {dataset_path}")
        print("See data/README.md for instructions on cloning SecAlertBench locally.")
        raise SystemExit(1)

    with dataset_path.open("r", encoding="utf-8") as f:
        records = json.load(f)

    if isinstance(records, dict):
        # Some exports wrap alerts under a top-level key
        for key in ("alerts", "data", "records", "items"):
            if key in records and isinstance(records[key], list):
                records = records[key]
                break

    print(f"Loaded {len(records)} records from {dataset_path}")
    if not records:
        return

    sample = records[0]
    print("Top-level keys in first record:", list(sample.keys()))

    label_keys = [k for k in ("label", "verdict", "ground_truth", "is_malicious") if k in sample]
    for key in label_keys:
        counts = Counter(str(r.get(key)) for r in records)
        print(f"Distribution for '{key}': {dict(counts)}")


if __name__ == "__main__":
    main()

