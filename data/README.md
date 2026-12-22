# SecAlertBench Local Dataset Setup

This directory is intentionally kept empty in Git (except for this `README.md`) so large dataset files are never committed to the repository.

## Downloading SecAlertBench Locally

Clone the official [SecAlertBench](https://github.com/Dxsssu/SecAlertBench) repository into `data/SecAlertBench/` (which is ignored by `.gitignore`):

```bash
cd data
git clone https://github.com/Dxsssu/SecAlertBench.git
```

The processed dataset file used by our exploration and benchmarking scripts is located at:

```text
data/SecAlertBench/0x02. Processed SecAlertBench Dataset/secalertbench.json
```

## Verifying the Dataset

From the repository root, run:

```bash
python3 scripts/explore_secalertbench.py
```

