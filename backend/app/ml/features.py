"""Shared feature extraction for Stage 1 XGBoost training and inference."""

from __future__ import annotations

from typing import Any

import pandas as pd

TEXT_COLUMNS = ["rule_name", "uri", "parameter", "req_body", "attack_type"]
CATEGORICAL_COLUMNS = ["method", "proto", "rsp_status", "kill_chain_all"]
NUMERIC_COLUMNS = [
    "sport",
    "dport",
    "req_body_len",
    "rsp_body_len",
    "uri_len",
    "parameter_len",
    "req_header_len",
    "rsp_header_len",
]


def _safe_str(value: Any) -> str:
    if value is None:
        return ""
    return str(value)


def _safe_port(value: Any) -> int:
    try:
        return int(str(value).strip())
    except (ValueError, TypeError):
        return 0


def build_feature_dataframe(records: list[dict[str, Any]]) -> pd.DataFrame:
    """Convert raw SecAlertBench-style alert dicts into a clean DataFrame
    with consistent text, categorical, and numeric columns.
    """
    rows: list[dict[str, Any]] = []
    for rec in records:
        req_body = _safe_str(rec.get("req_body"))
        rsp_body = _safe_str(rec.get("rsp_body"))
        uri = _safe_str(rec.get("uri"))
        parameter = _safe_str(rec.get("parameter"))
        req_header = _safe_str(rec.get("req_header"))
        rsp_header = _safe_str(rec.get("rsp_header"))

        row: dict[str, Any] = {
            "rule_name": _safe_str(rec.get("rule_name")),
            "uri": uri,
            "parameter": parameter,
            "req_body": req_body,
            "attack_type": _safe_str(rec.get("attack_type")),
            "method": _safe_str(rec.get("method")) or "UNKNOWN",
            "proto": _safe_str(rec.get("proto")) or "UNKNOWN",
            "rsp_status": _safe_str(rec.get("rsp_status")) or "0",
            "kill_chain_all": _safe_str(rec.get("kill_chain_all")) or "NONE",
            "sport": _safe_port(rec.get("sport")),
            "dport": _safe_port(rec.get("dport")),
            "req_body_len": len(req_body),
            "rsp_body_len": len(rsp_body),
            "uri_len": len(uri),
            "parameter_len": len(parameter),
            "req_header_len": len(req_header),
            "rsp_header_len": len(rsp_header),
        }
        rows.append(row)

    return pd.DataFrame(rows)

