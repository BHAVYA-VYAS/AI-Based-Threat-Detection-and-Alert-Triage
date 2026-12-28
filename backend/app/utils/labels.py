"""Deterministic Chinese-to-English display title mapping for SecAlertBench alerts.

Used strictly for UI presentation and Discord/SOAR notifications.
Raw alert payloads remain untouched so Stage 3 citation verification stays exact.
"""

from __future__ import annotations

from typing import Any

EXACT_RULE_MAP: dict[str, str] = {
    "SQL注入攻击(机器学习)": "SQL Injection Attack (ML Detected)",
    "SQL注入攻击(机器学习/编码不规范)": "SQL Injection Attack (ML / Malformed Encoding)",
    "SQL注入攻击": "SQL Injection Attack",
    "SQL注入(编码不规范)": "SQL Injection (Malformed Encoding)",
    "发现目录穿越攻击行为": "Directory Traversal Attack Detected",
    "发现敏感目录/文件探测行为": "Sensitive Directory / File Probing",
    "发现使用HTTP代理行为": "HTTP Proxy Usage Detected",
    "发现尝试请求Linux下敏感文件": "Linux Sensitive File Access Attempt",
    "路径穿越攻击(机器学习)": "Path Traversal Attack (ML Detected)",
    "疑似访问/下载脚本文件": "Suspicious Script File Access / Download",
    "敏感信息扫描(机器学习)": "Sensitive Information Scan (ML Detected)",
    "Web弱口令登录": "Web Weak Password Login Attempt",
    "Apache Log4j2 远程代码执行漏洞(CVE-2021-44228/CVE-2021-45046)": "Apache Log4j2 Remote Code Execution (CVE-2021-44228/45046)",
    "基于Basic Authentication认证弱口令": "HTTP Basic Auth Weak Password",
    "Java代码执行攻击(机器学习)": "Java Code Execution Attack (ML Detected)",
    "发现通过OPTIONS探测服务器信息": "HTTP OPTIONS Server Reconnaissance",
    "发现Web空口令登录行为": "Web Empty Password Login Attempt",
    "Bash Shellshock 任意命令执行漏洞(CVE-2014-6271)": "Bash Shellshock RCE (CVE-2014-6271)",
    "异常页面导致服务器路径泄漏": "Server Path Disclosure via Error Page",
    "Bash远程代码执行漏洞(CVE-2014-6271)": "Bash Remote Code Execution (CVE-2014-6271)",
    "发现管理员用户弱口令登录行为": "Admin Account Weak Password Login",
    "发现目录启用了自动目录列表功能": "Directory Listing Enabled",
    "发现敏感信息泄露": "Sensitive Information Disclosure",
    "发现系统命令注入行为": "OS Command Injection Detected",
    "发现Web服务探测行为": "Web Service Reconnaissance",
}

KEYWORD_RULE_MAP: tuple[tuple[str, str], ...] = (
    ("Log4j2", "Apache Log4j2 Remote Code Execution"),
    ("Spring Cloud Function", "Spring Cloud Function RCE"),
    ("Struts2", "Apache Struts2 Remote Code Execution"),
    ("Shellshock", "Bash Shellshock RCE (CVE-2014-6271)"),
    ("SQL注入", "SQL Injection Attack"),
    ("目录穿越", "Directory Traversal Attack"),
    ("路径穿越", "Path Traversal Attack"),
    ("敏感目录", "Sensitive Directory / File Probing"),
    ("敏感文件", "Sensitive File Access Attempt"),
    ("敏感信息扫描", "Sensitive Information Scan"),
    ("敏感信息泄露", "Sensitive Information Disclosure"),
    ("HTTP代理", "HTTP Proxy Usage Detected"),
    ("命令注入", "OS Command Injection"),
    ("代码执行", "Remote Code Execution"),
    ("弱口令", "Weak Password Login Attempt"),
    ("空口令", "Empty Password Login Attempt"),
    ("跨站脚本", "Cross-Site Scripting (XSS)"),
    ("XSS", "Cross-Site Scripting (XSS)"),
    ("文件上传", "Arbitrary File Upload Attempt"),
    ("文件下载", "Suspicious File Download"),
    ("文件包含", "Local / Remote File Inclusion"),
    ("目录列表", "Directory Listing Enabled"),
    ("探测", "Web Service Reconnaissance"),
)

ATTACK_TYPE_MAP: dict[str, str] = {
    "SQL注入": "SQL Injection",
    "代码执行": "Code Execution",
    "敏感信息/重要文件泄漏": "Sensitive File / Info Exposure",
    "目录遍历": "Directory Traversal",
    "命令执行": "Command Execution",
    "默认配置不当": "Default Misconfiguration",
    "弱口令": "Weak Credentials",
    "其他": "Other Security Event",
    "信息泄露": "Information Disclosure",
    "文件下载": "File Download",
    "非授权访问/权限绕过": "Unauthorized Access / Auth Bypass",
    "配置不当/错误": "Misconfiguration",
    "黑市工具": "Automated Scanner / Tooling",
    "文件读取": "Arbitrary File Read",
    "系统/服务配置不当": "System / Service Misconfiguration",
    "跨站脚本攻击（XSS）": "Cross-Site Scripting (XSS)",
    "文件上传": "File Upload",
    "URL跳转": "Open Redirect",
    "暴力猜解": "Brute Force",
    "逻辑/设计错误": "Logic / Design Flaw",
    "文件包含": "File Inclusion",
    "webshell上传": "Webshell Upload",
    "权限许可和访问控制": "Access Control Violation",
}


def _is_ascii(text: str) -> bool:
    return all(ord(ch) < 128 for ch in text)


def get_english_display_title(record: dict[str, Any], fallback_index: int = 0) -> str:
    """Return a clean English display title without mutating the raw alert record."""
    rule_name = str(record.get("rule_name") or "").strip()
    attack_type = str(record.get("attack_type") or "").strip()
    method = str(record.get("method") or "").strip()
    uri = str(record.get("uri") or "").strip()

    if rule_name in EXACT_RULE_MAP:
        return EXACT_RULE_MAP[rule_name]

    if rule_name:
        for keyword, english in KEYWORD_RULE_MAP:
            if keyword.lower() in rule_name.lower():
                return english
        if _is_ascii(rule_name):
            return rule_name[:140]

    mapped_type = ATTACK_TYPE_MAP.get(attack_type)
    if mapped_type:
        if method and uri:
            return f"{mapped_type} ({method} {uri})"[:140]
        return mapped_type

    if method and uri:
        return f"Security Alert: {method} {uri}"[:140]

    return f"SecAlertBench Security Event #{fallback_index + 1}"

