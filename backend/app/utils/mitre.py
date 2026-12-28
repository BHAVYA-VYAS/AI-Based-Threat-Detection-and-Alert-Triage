"""Deterministic MITRE ATT&CK tactic & technique mapping for SecAlertBench alerts.

Maps rule names, attack types, and URI patterns without relying on unverified LLM guesses.
"""

from __future__ import annotations

from typing import Any

_TECHNIQUE_RULES: tuple[tuple[tuple[str, ...], dict[str, str]], ...] = (
    (
        ("log4j", "jndi", "spring cloud", "struts2", "sql", "xss", "rce", "注入", "代码执行", "漏洞利用"),
        {
            "tactic": "Initial Access",
            "technique_id": "T1190",
            "technique_name": "Exploit Public-Facing Application",
            "label": "T1190 Exploit Public-Facing Application",
        },
    ),
    (
        ("shellshock", "command injection", "os command", "bash", "powershell", "命令执行", "webshell"),
        {
            "tactic": "Execution",
            "technique_id": "T1059",
            "technique_name": "Command and Scripting Interpreter",
            "label": "T1059 Command and Scripting Interpreter",
        },
    ),
    (
        ("directory traversal", "path traversal", "lfi", "directory listing", "目录穿越", "路径穿越", "目录遍历", "文件包含", "文件读取"),
        {
            "tactic": "Discovery",
            "technique_id": "T1083",
            "technique_name": "File and Directory Discovery",
            "label": "T1083 File and Directory Discovery",
        },
    ),
    (
        (".env", ".git", "actuator", "phpmyadmin", "sensitive", "credential", "敏感", "泄露", "弱口令", "空口令"),
        {
            "tactic": "Credential Access",
            "technique_id": "T1552",
            "technique_name": "Unsecured Credentials",
            "label": "T1552 Unsecured Credentials",
        },
    ),
    (
        (
            "weak password",
            "empty password",
            "weak credentials",
            "brute force",
            "credential stuffing",
            "default password",
            "basic authentication",
            "弱口令",
            "空口令",
            "暴力猜解",
        ),
        {
            "tactic": "Initial Access",
            "technique_id": "T1078",
            "technique_name": "Valid Accounts",
            "label": "T1078 Valid Accounts",
        },
    ),
    (
        ("scanner", "sqlmap", "nikto", "nmap", "nuclei", "options", "probing", "探测", "扫描", "黑市工具"),
        {
            "tactic": "Reconnaissance",
            "technique_id": "T1595",
            "technique_name": "Active Scanning",
            "label": "T1595 Active Scanning",
        },
    ),
    (
        ("proxy", "代理"),
        {
            "tactic": "Command and Control",
            "technique_id": "T1090",
            "technique_name": "Proxy",
            "label": "T1090 Proxy",
        },
    ),
)


def map_mitre_techniques(
    *,
    rule_name: str = "",
    attack_type: str = "",
    uri: str = "",
    display_title: str = "",
) -> list[dict[str, str]]:
    """Return a deduplicated list of matching MITRE ATT&CK technique dicts."""
    haystack = " ".join((rule_name, attack_type, uri, display_title)).lower()
    matched: list[dict[str, str]] = []
    seen_ids: set[str] = set()

    for keywords, tech in _TECHNIQUE_RULES:
        if any(kw in haystack for kw in keywords):
            tid = tech["technique_id"]
            if tid not in seen_ids:
                seen_ids.add(tid)
                matched.append(dict(tech))

    return matched[:3]


def map_mitre_from_record(record: dict[str, Any], display_title: str = "") -> list[dict[str, str]]:
    return map_mitre_techniques(
        rule_name=str(record.get("rule_name") or ""),
        attack_type=str(record.get("attack_type") or ""),
        uri=str(record.get("uri") or ""),
        display_title=display_title,
    )

