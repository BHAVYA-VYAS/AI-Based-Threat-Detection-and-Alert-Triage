import { clsx, type ClassValue } from "clsx";
import { twMerge } from "tailwind-merge";

import type { AlertInput, ReviewStatus, Severity, TriageResponse } from "@/lib/api";

export function cn(...inputs: ClassValue[]): string {
  return twMerge(clsx(inputs));
}

export function formatTimestamp(ts?: string | null): string {
  if (!ts) return "—";
  const date = new Date(ts);
  if (Number.isNaN(date.getTime())) return ts;
  return date.toLocaleString("en-US", {
    month: "short",
    day: "2-digit",
    hour: "2-digit",
    minute: "2-digit",
    second: "2-digit",
    hour12: false,
  });
}

const SLA_MINUTES: Record<Severity, number> = {
  critical: 15,
  high: 60,
  medium: 240,
  low: 480,
};

export function getSlaStatus(
  severity: Severity,
  timestamp?: string | null,
  reviewStatus?: ReviewStatus
): { label: string; tone: "ok" | "warn" | "breach" | "closed" } {
  if (
    reviewStatus === "contained" ||
    reviewStatus === "resolved" ||
    reviewStatus === "false_positive"
  ) {
    return { label: "SLA Met", tone: "closed" };
  }

  const targetMinutes = SLA_MINUTES[severity] ?? 240;
  if (!timestamp) {
    return {
      label: targetMinutes >= 60 ? `SLA ${targetMinutes / 60}h` : `SLA ${targetMinutes}m`,
      tone: "ok",
    };
  }

  const created = new Date(timestamp).getTime();
  if (Number.isNaN(created)) {
    return { label: `SLA ${targetMinutes}m`, tone: "ok" };
  }

  const remainingMs = created + targetMinutes * 60_000 - Date.now();
  if (remainingMs <= 0) {
    const overdueMin = Math.max(1, Math.round(Math.abs(remainingMs) / 60_000));
    return { label: `SLA -${overdueMin}m`, tone: "breach" };
  }

  const remMin = Math.ceil(remainingMs / 60_000);
  const label = remMin >= 60 ? `SLA ${Math.floor(remMin / 60)}h ${remMin % 60}m` : `SLA ${remMin}m`;
  return {
    label,
    tone: remMin <= Math.max(5, targetMinutes * 0.25) ? "warn" : "ok",
  };
}

export function formatMttc(seconds?: number | null): string {
  if (seconds === null || seconds === undefined) return "—";
  if (seconds < 60) return `${seconds.toFixed(0)}s`;
  const mins = Math.floor(seconds / 60);
  const rem = Math.round(seconds % 60);
  return `${mins}m ${rem}s`;
}

export function toOcsfFinding(
  alert: AlertInput,
  triage?: TriageResponse | null
): Record<string, unknown> {
  const severityIdMap: Record<Severity, number> = {
    low: 2,
    medium: 3,
    high: 4,
    critical: 5,
  };
  const p = alert.raw_payload || {};
  const sip = String(p.sip || p.src_ip || "");
  const dip = String(p.dip || p.dst_ip || "");

  return {
    class_uid: 2004,
    class_name: "Detection Finding",
    category_uid: 2,
    category_name: "Findings",
    activity_id: 1,
    activity_name: "Create",
    time: alert.timestamp || new Date().toISOString(),
    severity_id: severityIdMap[alert.severity] ?? 3,
    severity: alert.severity.toUpperCase(),
    status: alert.review_status || "open",
    finding_info: {
      uid: alert.alert_id,
      title: alert.display_title || alert.title,
      desc: triage?.explanation || alert.title,
      types: p.attack_type ? [String(p.attack_type)] : [],
    },
    src_endpoint: {
      ip: sip || undefined,
      port: p.sport ? Number(p.sport) || undefined : undefined,
    },
    dst_endpoint: {
      ip: dip || undefined,
      port: p.dport ? Number(p.dport) || undefined : undefined,
    },
    http_request: {
      http_method: p.method || undefined,
      url: {
        path: p.uri || undefined,
        query_string: p.parameter || undefined,
      },
      user_agent: undefined,
    },
    unmapped: {
      stage1_score: triage?.stage1_score ?? null,
      verdict: triage?.verdict ?? null,
      verification_passed: triage?.verification_passed ?? null,
      threat_intel: triage?.threat_intel ?? null,
    },
  };
}
