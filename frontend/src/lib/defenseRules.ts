import type { AlertInput, CorrelatedIncident, TriageResponse } from "@/lib/api";

function sanitizeIp(raw: unknown): string {
  const s = String(raw || "").trim();
  return /^[0-9a-fA-F:.]{3,45}$/.test(s) ? s : "192.0.2.1";
}

function sanitizePath(raw: unknown): string {
  const s = String(raw || "/").trim().replace(/[\r\n"'`;{}]/g, "");
  return s.startsWith("/") ? s.slice(0, 120) : `/${s.slice(0, 119)}`;
}

function escapeYaml(raw: unknown): string {
  return String(raw || "")
    .replace(/[\r\n]/g, " ")
    .replace(/"/g, '\\"')
    .slice(0, 160);
}

export interface DefenseRulePack {
  nginx: string;
  modsecurity: string;
  sigma: string;
}

/**
 * Deterministically generate inert, copy-ready defense rules from alert telemetry.
 * All attacker-controlled strings are strictly sanitized/escaped as inert text.
 */
export function generateDefenseRules(alert: AlertInput): DefenseRulePack {
  const p = alert.raw_payload || {};
  const sip = sanitizeIp(p.sip || p.src_ip);
  const uri = sanitizePath(p.uri);
  const title = escapeYaml(alert.display_title || alert.title);
  const attackType = escapeYaml(p.attack_type || "Web Probe");

  const nginx = `# Block malicious source IP & protect targeted URI (${alert.alert_id})
location = ${uri} {
    deny ${sip};
    # allow 10.0.0.0/8;
    return 403;
}`;

  const modsecurity = `# ModSecurity / WAF Rule for ${alert.alert_id} (${title})
SecRule REMOTE_ADDR "@ipMatch ${sip}" \\
    "id:990001,phase:1,deny,status:403,log,msg:'Blocked ${title}'"
SecRule REQUEST_URI "@streq ${uri}" \\
    "id:990002,phase:1,t:lowercase,log,pass,msg:'Monitored URI probe: ${attackType}'"`;

  const sigma = `title: ${title}
id: ${alert.alert_id.toLowerCase()}-detection
status: experimental
description: Auto-generated Sigma rule from SecAlertBench alert ${alert.alert_id}
logsource:
  category: webserver
detection:
  selection:
    c-ip: "${sip}"
    cs-uri-stem: "${escapeYaml(uri)}"
  condition: selection
level: ${alert.severity}
tags:
  - attack.initial_access`;

  return { nginx, modsecurity, sigma };
}

export function generateAlertForensicMarkdown(
  alert: AlertInput,
  triage?: TriageResponse | null
): string {
  const p = alert.raw_payload || {};
  const sip = String(p.sip || p.src_ip || "N/A");
  const intel = triage?.threat_intel;
  const citations = (triage?.cited_evidence || [])
    .map(
      (c) =>
        `- **\`${c.field}\`** (${c.verified ? "Verified" : "Unverified"}): \`${c.value}\` — ${c.reason}`
    )
    .join("\n");

  const mitreLines = (alert.mitre_techniques || [])
    .map((m) => `- **${m.technique_id}** — ${m.technique_name} (${m.tactic})`)
    .join("\n");

  return `# Forensic Triage Report: ${alert.alert_id}

- **Title:** ${alert.display_title || alert.title}
- **Severity:** ${alert.severity.toUpperCase()}
- **Case Status:** ${alert.review_status || "open"}
- **Timestamp:** ${alert.timestamp || "N/A"}
- **Source IP (IOC):** \`${sip}\`
- **URI / Method:** \`${String(p.method || "GET")} ${String(p.uri || "/")}\`

## MITRE ATT&CK Mapping
${mitreLines || "- None mapped."}

## 3-Stage Triage Verdict
- **Final Verdict:** \`${triage?.verdict || "pending"}\`
- **Stage 1 XGBoost P(Attack):** ${triage ? `${(triage.stage1_score * 100).toFixed(1)}%` : "N/A"}
- **Confidence:** ${triage ? `${(triage.confidence * 100).toFixed(0)}%` : "N/A"}
- **Pipeline Mode:** \`${triage?.pipeline_mode || "N/A"}\`

### Analyst Reasoning
${triage?.explanation || "Triage has not been run yet."}

## Threat Intel Enrichment
- **Provider:** ${intel?.source || "N/A"}
- **Abuse Confidence Score:** ${intel ? `${intel.abuse_confidence_score}/100` : "N/A"}
- **Summary:** ${intel?.summary || "N/A"}

## Verified Evidence Citations
${citations || "- No citations recorded."}

## Recommended Remediation
1. Block or rate-limit source IP \`${sip}\` at perimeter WAF/firewall if confirmed malicious.
2. Audit targeted endpoint \`${String(p.uri || "/")}\` for vulnerable dependencies or exposed configuration.
3. Retain raw telemetry and mark case status as \`Contained\` / \`Resolved\`.
`;
}

export function generateIncidentForensicMarkdown(
  incident: CorrelatedIncident
): string {
  const alertLines = incident.alerts
    .map(
      (a) =>
        `- **${a.alert_id}** (${a.severity.toUpperCase()}) — ${a.display_title || a.title} @ ${a.timestamp || "N/A"}`
    )
    .join("\n");

  return `# Incident Forensic Brief: ${incident.incident_id}

- **Source IP (IOC):** \`${incident.sip}\`
- **Aggregated Severity:** ${incident.severity.toUpperCase()}
- **Combined Verdict:** \`${incident.combined_verdict}\`
- **Status:** ${incident.status}
- **Alert Count:** ${incident.alert_count}
- **First Seen:** ${incident.first_seen}
- **Last Seen:** ${incident.last_seen}

## Observed Attack Stages / Rules
${incident.attack_stages.map((s) => `- ${s}`).join("\n")}

## Correlated Timeline
${alertLines}

## Recommended Containment
1. Block \`${incident.sip}\` via SOAR \`block_ip\` playbook.
2. Review all ${incident.alert_count} correlated alerts in Investigation View.
3. Export OCSF findings to downstream SIEM if escalation is required.
`;
}

export function downloadMarkdownFile(filename: string, content: string): void {
  const blob = new Blob([content], { type: "text/markdown;charset=utf-8" });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  a.remove();
  URL.revokeObjectURL(url);
}

