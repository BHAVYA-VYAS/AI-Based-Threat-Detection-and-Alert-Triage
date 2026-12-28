"use client";

import { useEffect, useState } from "react";
import {
  AlertTriangle,
  Bell,
  Check,
  CheckCircle2,
  Copy,
  FileWarning,
  Loader2,
  Play,
  ShieldBan,
  ShieldCheck,
  Ticket,
} from "lucide-react";
import { toast } from "sonner";

import {
  executeSoarAction,
  fetchSoarLogs,
  type AlertInput,
  type SOARActionType,
  type SOARAuditEntry,
  type TriageResponse,
  type Verdict,
} from "@/lib/api";
import { cn, formatTimestamp } from "@/lib/utils";

interface InvestigationViewTabProps {
  alert: AlertInput;
  triageResult: TriageResponse | null;
  loading: boolean;
  error: string | null;
  onRunTriage: (alert: AlertInput) => void;
}

const VERDICT_META: Record<
  Verdict,
  { label: string; pill: string; dot: string }
> = {
  true_positive: {
    label: "TRUE POSITIVE",
    pill: "border-rose-500/35 bg-rose-500/10 text-rose-300",
    dot: "bg-rose-400",
  },
  false_positive: {
    label: "FALSE POSITIVE",
    pill: "border-emerald-500/35 bg-emerald-500/10 text-emerald-300",
    dot: "bg-emerald-400",
  },
  needs_human_review: {
    label: "ABSTAIN / REVIEW",
    pill: "border-amber-500/35 bg-amber-500/10 text-amber-300",
    dot: "bg-amber-400",
  },
  human_escalation: {
    label: "ABSTAIN / ESCALATED",
    pill: "border-amber-500/40 bg-amber-500/15 text-amber-200",
    dot: "bg-amber-400",
  },
};

const STRUCTURED_FIELDS = [
  "sip",
  "dip",
  "sport",
  "dport",
  "method",
  "uri",
  "host",
  "rsp_status",
  "attack_type",
  "parameter",
];

function parseIntelMetadata(summary?: string): {
  reports: string;
  country: string;
  isp: string;
} {
  if (!summary) return { reports: "—", country: "—", isp: "—" };
  const match = summary.match(/\((\d+)\s+reports,\s*([^,]+),\s*([^)]+)\)/i);
  if (!match) return { reports: "—", country: "—", isp: "—" };
  return {
    reports: match[1] || "—",
    country: match[2]?.trim() || "—",
    isp: match[3]?.trim() || "—",
  };
}

export function InvestigationViewTab({
  alert,
  triageResult,
  loading,
  error,
  onRunTriage,
}: InvestigationViewTabProps) {
  const [soarBusy, setSoarBusy] = useState<SOARActionType | null>(null);
  const [soarLogs, setSoarLogs] = useState<SOARAuditEntry[]>([]);
  const [telemetryMode, setTelemetryMode] = useState<"structured" | "raw">("structured");
  const [copiedKey, setCopiedKey] = useState<string | null>(null);

  const sip =
    triageResult?.threat_intel?.ip ||
    String(alert.raw_payload.sip || alert.raw_payload.src_ip || "").trim() ||
    undefined;

  useEffect(() => {
    fetchSoarLogs(8)
      .then((res) => setSoarLogs(res.logs))
      .catch(() => {
        // Backend offline
      });
  }, [triageResult?.alert_id]);

  function copyText(label: string, value: string) {
    void navigator.clipboard?.writeText(value);
    setCopiedKey(label);
    toast.success(`Copied ${label}`);
    setTimeout(() => setCopiedKey(null), 1500);
  }

  async function handleSoar(action: SOARActionType) {
    setSoarBusy(action);
    try {
      const res = await executeSoarAction({
        action,
        alert_id: alert.alert_id,
        sip,
        title: alert.display_title || alert.title,
        verdict: triageResult?.verdict,
        stage1_score: triageResult?.stage1_score,
        confidence: triageResult?.confidence,
        threat_intel: triageResult?.threat_intel,
        details: triageResult?.explanation,
      });
      toast.success(res.audit_entry.message);
      const updated = await fetchSoarLogs(8);
      setSoarLogs(updated.logs);
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "SOAR action failed.");
    } finally {
      setSoarBusy(null);
    }
  }

  const intel = triageResult?.threat_intel;
  const intelMeta = parseIntelMetadata(intel?.summary);
  const soarTriggeredForAlert = soarLogs.some((l) => l.alert_id === alert.alert_id);

  // 4-step pipeline stepper state
  const step1Done = Boolean(triageResult);
  const step2Fallback = triageResult?.pipeline_mode === "stage1_fallback";
  const step2Done = Boolean(triageResult);
  const step3Done = Boolean(triageResult);
  const step3Passed = triageResult?.verification_passed ?? false;

  const steps = [
    {
      id: 1,
      label: "1. XGBoost Triage",
      status: loading ? "running" : step1Done ? "done" : "idle",
      detail: triageResult
        ? `P(Attack) ${(triageResult.stage1_score * 100).toFixed(1)}%`
        : "Waiting",
    },
    {
      id: 2,
      label: "2. Gemini Analysis",
      status: loading
        ? "running"
        : step2Done
          ? step2Fallback
            ? "warn"
            : "done"
          : "idle",
      detail: triageResult
        ? step2Fallback
          ? "Stage 1 Fallback"
          : "Structured JSON"
        : "Waiting",
    },
    {
      id: 3,
      label: "3. Evidence Verifier",
      status: loading
        ? "running"
        : step3Done
          ? step3Passed
            ? "done"
            : "warn"
          : "idle",
      detail: triageResult
        ? `${triageResult.verified_count}/${triageResult.cited_evidence.length} Verified`
        : "Waiting",
    },
    {
      id: 4,
      label: "4. SOAR Response",
      status: soarTriggeredForAlert ? "done" : intel ? "ready" : "idle",
      detail: soarTriggeredForAlert
        ? "Action Logged"
        : intel
          ? "Intel Enriched"
          : "Standby",
    },
  ];

  return (
    <section className="space-y-5">
      {/* Header Strip */}
      <div className="flex flex-wrap items-center justify-between gap-4 rounded-xl border border-white/[0.08] bg-[#0F0F12] p-5">
        <div className="space-y-1.5">
          <div className="flex flex-wrap items-center gap-2 text-xs text-[#A1A1AA]">
            <span className="font-mono font-medium text-[#F4F4F5]">{alert.alert_id}</span>
            {alert.is_live && (
              <span className="inline-flex items-center gap-1 rounded-full border border-rose-500/40 bg-rose-500/15 px-2 py-0.5 text-[10px] font-semibold uppercase text-rose-300">
                <span className="h-1.5 w-1.5 animate-pulse rounded-full bg-rose-400" />
                LIVE
              </span>
            )}
            <span className="text-[#71717A]">•</span>
            <span className="font-mono text-[#A1A1AA]">{alert.source}</span>
            {alert.timestamp && (
              <>
                <span className="text-[#71717A]">•</span>
                <span className="font-mono text-[#71717A]">
                  {formatTimestamp(alert.timestamp)}
                </span>
              </>
            )}
          </div>
          <h2 className="text-lg font-semibold tracking-tight text-[#F4F4F5]">
            {alert.display_title || alert.title}
          </h2>
        </div>

        <button
          type="button"
          disabled={loading}
          onClick={() => onRunTriage(alert)}
          className="inline-flex items-center gap-2 rounded-lg bg-[#F4F4F5] px-4 py-2 text-xs font-semibold text-[#09090B] transition-all duration-150 hover:bg-white disabled:cursor-not-allowed disabled:opacity-60"
        >
          {loading ? (
            <>
              <Loader2 className="h-3.5 w-3.5 animate-spin" />
              Running Pipeline...
            </>
          ) : (
            <>
              <Play className="h-3.5 w-3.5 fill-current" />
              Run Triage
            </>
          )}
        </button>
      </div>

      {/* 4-Step Pipeline Stepper Bar */}
      <div className="rounded-xl border border-white/[0.08] bg-[#0F0F12] px-5 py-3.5">
        <div className="grid gap-3 md:grid-cols-4">
          {steps.map((s, idx) => (
            <div key={s.id} className="relative flex items-center gap-3">
              <div
                className={cn(
                  "flex h-6 w-6 shrink-0 items-center justify-center rounded-full border text-[11px] font-mono",
                  s.status === "done" &&
                    "border-emerald-500/40 bg-emerald-500/15 text-emerald-300",
                  s.status === "warn" &&
                    "border-amber-500/40 bg-amber-500/15 text-amber-300",
                  s.status === "running" &&
                    "border-indigo-500/40 bg-indigo-500/15 text-indigo-300",
                  s.status === "ready" &&
                    "border-indigo-500/30 bg-indigo-500/10 text-indigo-200",
                  s.status === "idle" &&
                    "border-white/[0.1] bg-[#0B0B0D] text-[#71717A]"
                )}
              >
                {s.status === "running" ? (
                  <Loader2 className="h-3 w-3 animate-spin" />
                ) : s.status === "done" ? (
                  <Check className="h-3 w-3" />
                ) : (
                  s.id
                )}
              </div>
              <div className="min-w-0 flex-1">
                <p className="truncate text-xs font-medium text-[#F4F4F5]">{s.label}</p>
                <p className="truncate font-mono text-[11px] tabular-nums text-[#71717A]">
                  {s.detail}
                </p>
              </div>
              {idx < steps.length - 1 && (
                <div className="hidden h-px flex-1 bg-white/[0.08] md:block" />
              )}
            </div>
          ))}
        </div>
      </div>

      {error && (
        <div className="flex items-start gap-2.5 rounded-xl border border-rose-500/35 bg-rose-500/10 p-4 text-xs text-rose-200">
          <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0 text-rose-400" />
          <span>{error}</span>
        </div>
      )}

      {triageResult?.abstention_reason && (
        <div className="flex items-start gap-3 rounded-xl border border-amber-500/40 bg-amber-500/10 p-4 text-xs text-amber-100">
          <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0 text-amber-400" />
          <div>
            <div className="font-semibold uppercase tracking-wider text-amber-300">
              Stage 3 Abstention Gate Triggered — Human Escalation
            </div>
            <p className="mt-1 text-amber-100/90">{triageResult.abstention_reason}</p>
          </div>
        </div>
      )}

      {/* 2-Column Analyst Split Layout (60% / 40%) */}
      <div className="grid gap-5 lg:grid-cols-12">
        {/* Left Column (~60%) */}
        <div className="space-y-5 lg:col-span-7">
          {/* Verdict & Reasoning Card */}
          <div className="rounded-xl border border-white/[0.08] bg-[#0F0F12] p-5">
            <div className="flex items-center justify-between gap-2">
              <h3 className="text-xs font-semibold uppercase tracking-wider text-[#A1A1AA]">
                Verdict &amp; Analyst Reasoning
              </h3>
              {triageResult && (
                <span className="rounded-md border border-white/[0.08] bg-[#0B0B0D] px-2 py-0.5 font-mono text-[11px] text-[#71717A]">
                  {triageResult.pipeline_mode}
                </span>
              )}
            </div>

            {loading ? (
              <div className="mt-4 space-y-3">
                <div className="h-6 w-48 animate-pulse rounded bg-white/[0.06]" />
                <div className="h-16 w-full animate-pulse rounded bg-white/[0.06]" />
              </div>
            ) : !triageResult ? (
              <div className="mt-4 rounded-lg border border-dashed border-white/[0.1] bg-[#0B0B0D] p-5 text-center text-xs text-[#71717A]">
                Click <span className="font-medium text-[#F4F4F5]">Run Triage</span> to
                execute Stage 1–3 analysis on this alert.
              </div>
            ) : (
              <div className="mt-4 space-y-4">
                <div className="flex flex-wrap items-center gap-2">
                  <span
                    className={cn(
                      "inline-flex items-center gap-1.5 rounded-full border px-3 py-1 text-xs font-semibold tracking-wide",
                      VERDICT_META[triageResult.verdict].pill
                    )}
                  >
                    <span
                      className={cn(
                        "h-1.5 w-1.5 rounded-full",
                        VERDICT_META[triageResult.verdict].dot
                      )}
                    />
                    {VERDICT_META[triageResult.verdict].label}
                  </span>

                  <span className="rounded-md border border-white/[0.08] bg-[#0B0B0D] px-2.5 py-1 font-mono text-xs tabular-nums text-[#F4F4F5]">
                    Stage 1: {(triageResult.stage1_score * 100).toFixed(1)}%
                  </span>

                  <span className="rounded-md border border-white/[0.08] bg-[#0B0B0D] px-2.5 py-1 font-mono text-xs tabular-nums text-[#F4F4F5]">
                    Conf: {(triageResult.confidence * 100).toFixed(0)}%
                  </span>

                  <span
                    className={cn(
                      "rounded-md border px-2.5 py-1 font-mono text-xs tabular-nums",
                      triageResult.verification_passed
                        ? "border-emerald-500/30 bg-emerald-500/10 text-emerald-300"
                        : "border-rose-500/35 bg-rose-500/10 text-rose-300"
                    )}
                  >
                    Verified {triageResult.verified_count}/
                    {triageResult.cited_evidence.length}
                  </span>
                </div>

                <div className="rounded-lg border border-white/[0.06] bg-[#0B0B0D] p-3.5 text-sm leading-relaxed text-[#F4F4F5]">
                  {triageResult.explanation}
                </div>
              </div>
            )}
          </div>

          {/* Cited Evidence Grid */}
          {triageResult && (
            <div className="rounded-xl border border-white/[0.08] bg-[#0F0F12] p-5">
              <h3 className="text-xs font-semibold uppercase tracking-wider text-[#A1A1AA]">
                Cited Evidence ({triageResult.cited_evidence.length})
              </h3>
              <div className="mt-3 grid gap-2.5 sm:grid-cols-2">
                {triageResult.cited_evidence.map((item, idx) => (
                  <div
                    key={`${item.field}-${idx}`}
                    className={cn(
                      "rounded-lg border p-3 text-xs transition-colors duration-150",
                      item.verified
                        ? "border-emerald-500/25 bg-[#0B0B0D]"
                        : "border-rose-500/35 bg-rose-500/[0.06]"
                    )}
                  >
                    <div className="flex items-center justify-between gap-2">
                      <div className="flex items-center gap-1.5">
                        {item.verified ? (
                          <CheckCircle2 className="h-3.5 w-3.5 text-emerald-400" />
                        ) : (
                          <FileWarning className="h-3.5 w-3.5 text-rose-400" />
                        )}
                        <span className="font-mono font-medium text-indigo-300">
                          {item.field}
                        </span>
                      </div>
                      <button
                        type="button"
                        onClick={() => copyText(item.field, item.value)}
                        className="rounded p-1 text-[#71717A] hover:bg-white/[0.06] hover:text-[#F4F4F5]"
                        title="Copy value"
                      >
                        {copiedKey === item.field ? (
                          <Check className="h-3 w-3 text-emerald-400" />
                        ) : (
                          <Copy className="h-3 w-3" />
                        )}
                      </button>
                    </div>
                    <div className="mt-1.5 truncate rounded border border-white/[0.06] bg-[#09090B] px-2 py-1 font-mono text-[11px] text-[#F4F4F5]">
                      {item.value}
                    </div>
                    <p className="mt-1.5 text-[11px] leading-snug text-[#A1A1AA]">
                      {item.reason}
                    </p>
                  </div>
                ))}
              </div>
            </div>
          )}

          {/* Raw Telemetry Inspector */}
          <div className="rounded-xl border border-white/[0.08] bg-[#0F0F12] p-5">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <h3 className="text-xs font-semibold uppercase tracking-wider text-[#A1A1AA]">
                Telemetry Inspector
              </h3>
              <div className="flex items-center gap-2">
                <div className="inline-flex rounded-lg border border-white/[0.08] bg-[#0B0B0D] p-0.5 text-[11px]">
                  <button
                    type="button"
                    onClick={() => setTelemetryMode("structured")}
                    className={cn(
                      "rounded-md px-2.5 py-1 font-medium transition-colors duration-150",
                      telemetryMode === "structured"
                        ? "bg-white/[0.1] text-[#F4F4F5]"
                        : "text-[#71717A] hover:text-[#A1A1AA]"
                    )}
                  >
                    Structured
                  </button>
                  <button
                    type="button"
                    onClick={() => setTelemetryMode("raw")}
                    className={cn(
                      "rounded-md px-2.5 py-1 font-medium transition-colors duration-150",
                      telemetryMode === "raw"
                        ? "bg-white/[0.1] text-[#F4F4F5]"
                        : "text-[#71717A] hover:text-[#A1A1AA]"
                    )}
                  >
                    Raw JSON
                  </button>
                </div>
                <button
                  type="button"
                  onClick={() =>
                    copyText("JSON", JSON.stringify(alert.raw_payload, null, 2))
                  }
                  className="inline-flex items-center gap-1 rounded-lg border border-white/[0.08] bg-[#0B0B0D] px-2.5 py-1 text-[11px] text-[#A1A1AA] hover:text-[#F4F4F5]"
                >
                  <Copy className="h-3 w-3" />
                  Copy JSON
                </button>
              </div>
            </div>

            {telemetryMode === "structured" ? (
              <dl className="mt-3 divide-y divide-white/[0.06] rounded-lg border border-white/[0.06] bg-[#0B0B0D] text-xs">
                {STRUCTURED_FIELDS.map((field) => {
                  const rawVal = alert.raw_payload[field];
                  const val =
                    rawVal !== undefined && rawVal !== null && String(rawVal).trim() !== ""
                      ? String(rawVal)
                      : "—";
                  return (
                    <div
                      key={field}
                      className="grid grid-cols-3 gap-3 px-3 py-2"
                    >
                      <dt className="font-mono text-[#71717A]">{field}</dt>
                      <dd className="col-span-2 break-all font-mono text-[#F4F4F5]">
                        {val}
                      </dd>
                    </div>
                  );
                })}
              </dl>
            ) : (
              <pre className="mt-3 max-h-[380px] overflow-auto rounded-lg border border-white/[0.06] bg-[#0B0B0D] p-3.5 font-mono text-[11px] leading-relaxed text-indigo-200/90">
                {JSON.stringify(alert.raw_payload, null, 2)}
              </pre>
            )}
          </div>
        </div>

        {/* Right Column (~40%) */}
        <div className="space-y-5 lg:col-span-5">
          {/* Threat Intel Card */}
          <div className="rounded-xl border border-white/[0.08] bg-[#0F0F12] p-5">
            <div className="flex items-center justify-between gap-2">
              <h3 className="text-xs font-semibold uppercase tracking-wider text-[#A1A1AA]">
                Threat Intel Enrichment
              </h3>
              {intel && (
                <span className="rounded border border-white/[0.08] bg-[#0B0B0D] px-2 py-0.5 font-mono text-[10px] uppercase text-[#A1A1AA]">
                  {intel.source}
                </span>
              )}
            </div>

            {intel ? (
              <div className="mt-3.5 space-y-3.5">
                <div className="flex items-center justify-between gap-2">
                  <div className="flex items-center gap-2">
                    <span className="font-mono text-base font-semibold tabular-nums text-[#F4F4F5]">
                      {intel.ip}
                    </span>
                    <button
                      type="button"
                      onClick={() => copyText("IP", intel.ip)}
                      className="rounded p-1 text-[#71717A] hover:bg-white/[0.06] hover:text-[#F4F4F5]"
                    >
                      <Copy className="h-3 w-3" />
                    </button>
                  </div>
                  <span
                    className={cn(
                      "rounded-full border px-2 py-0.5 font-mono text-[11px] tabular-nums",
                      intel.is_private
                        ? "border-white/[0.1] bg-[#0B0B0D] text-[#A1A1AA]"
                        : intel.abuse_confidence_score >= 50
                          ? "border-rose-500/35 bg-rose-500/10 text-rose-300"
                          : "border-emerald-500/35 bg-emerald-500/10 text-emerald-300"
                    )}
                  >
                    {intel.is_private
                      ? "Private RFC1918"
                      : `${intel.abuse_confidence_score}/100`}
                  </span>
                </div>

                {/* 0-100 Abuse Score Horizontal Progress Bar */}
                <div className="space-y-1">
                  <div className="flex justify-between text-[11px] text-[#71717A]">
                    <span>Abuse Confidence</span>
                    <span className="font-mono tabular-nums text-[#A1A1AA]">
                      {intel.abuse_confidence_score}%
                    </span>
                  </div>
                  <div className="h-1.5 w-full overflow-hidden rounded-full bg-white/[0.06]">
                    <div
                      className={cn(
                        "h-full rounded-full transition-all duration-300",
                        intel.abuse_confidence_score >= 70
                          ? "bg-rose-500"
                          : intel.abuse_confidence_score >= 30
                            ? "bg-amber-500"
                            : "bg-emerald-500"
                      )}
                      style={{
                        width: `${Math.min(100, Math.max(4, intel.abuse_confidence_score))}%`,
                      }}
                    />
                  </div>
                </div>

                <div className="grid grid-cols-3 gap-2 rounded-lg border border-white/[0.06] bg-[#0B0B0D] p-2.5 text-[11px]">
                  <div>
                    <div className="text-[#71717A]">Reports</div>
                    <div className="mt-0.5 font-mono tabular-nums text-[#F4F4F5]">
                      {intelMeta.reports}
                    </div>
                  </div>
                  <div>
                    <div className="text-[#71717A]">Country</div>
                    <div className="mt-0.5 font-mono text-[#F4F4F5]">
                      {intelMeta.country}
                    </div>
                  </div>
                  <div>
                    <div className="text-[#71717A]">ISP</div>
                    <div className="mt-0.5 truncate font-mono text-[#F4F4F5]" title={intelMeta.isp}>
                      {intelMeta.isp}
                    </div>
                  </div>
                </div>

                <p className="text-xs leading-relaxed text-[#A1A1AA]">{intel.summary}</p>
              </div>
            ) : (
              <p className="mt-3 text-xs text-[#71717A]">
                Run triage to enrich <code className="font-mono text-[#F4F4F5]">sip</code> (
                {sip || "N/A"}) via AbuseIPDB / local intel.
              </p>
            )}
          </div>

          {/* SOAR Playbook Actions */}
          <div className="rounded-xl border border-white/[0.08] bg-[#0F0F12] p-5">
            <h3 className="text-xs font-semibold uppercase tracking-wider text-[#A1A1AA]">
              SOAR Playbook Actions
            </h3>
            <div className="mt-3 grid gap-2">
              <button
                type="button"
                disabled={soarBusy !== null}
                onClick={() => void handleSoar("block_ip")}
                className="flex items-center justify-between rounded-lg border border-rose-500/30 bg-rose-500/10 px-3.5 py-2 text-xs font-medium text-rose-200 transition-colors duration-150 hover:bg-rose-500/20 disabled:opacity-50"
              >
                <span className="inline-flex items-center gap-2">
                  <ShieldBan className="h-3.5 w-3.5 text-rose-400" />
                  {soarBusy === "block_ip" ? "Blocking Source IP..." : "Block Source IP"}
                </span>
                <span className="font-mono text-[11px] text-rose-300/80">{sip || "—"}</span>
              </button>

              <button
                type="button"
                disabled={soarBusy !== null}
                onClick={() => void handleSoar("escalate_ticket")}
                className="flex items-center justify-between rounded-lg border border-amber-500/30 bg-amber-500/10 px-3.5 py-2 text-xs font-medium text-amber-200 transition-colors duration-150 hover:bg-amber-500/20 disabled:opacity-50"
              >
                <span className="inline-flex items-center gap-2">
                  <Ticket className="h-3.5 w-3.5 text-amber-400" />
                  {soarBusy === "escalate_ticket"
                    ? "Creating Incident Ticket..."
                    : "Escalate Ticket"}
                </span>
                <span className="font-mono text-[11px] text-amber-300/80">
                  INC-{alert.alert_id}
                </span>
              </button>

              <button
                type="button"
                disabled={soarBusy !== null}
                onClick={() => void handleSoar("send_webhook")}
                className="flex items-center justify-between rounded-lg border border-indigo-500/30 bg-indigo-500/10 px-3.5 py-2 text-xs font-medium text-indigo-200 transition-colors duration-150 hover:bg-indigo-500/20 disabled:opacity-50"
              >
                <span className="inline-flex items-center gap-2">
                  <Bell className="h-3.5 w-3.5 text-indigo-400" />
                  {soarBusy === "send_webhook"
                    ? "Dispatching Webhook..."
                    : "Notify Webhook"}
                </span>
                <span className="font-mono text-[11px] text-indigo-300/80">Discord / SIEM</span>
              </button>
            </div>
          </div>

          {/* Recent SOAR Audit Timeline */}
          <div className="rounded-xl border border-white/[0.08] bg-[#0F0F12] p-5">
            <div className="flex items-center justify-between">
              <h3 className="text-xs font-semibold uppercase tracking-wider text-[#A1A1AA]">
                SOAR Audit Timeline
              </h3>
              <ShieldCheck className="h-3.5 w-3.5 text-[#71717A]" />
            </div>

            {soarLogs.length === 0 ? (
              <p className="mt-3 text-xs text-[#71717A]">
                No SOAR actions recorded yet in this session.
              </p>
            ) : (
              <div className="mt-3.5 space-y-3 border-l border-white/[0.08] pl-3.5">
                {soarLogs.map((entry, idx) => (
                  <div key={`${entry.timestamp}-${idx}`} className="relative text-xs">
                    <span className="absolute -left-[19px] top-1.5 h-2 w-2 rounded-full border border-[#09090B] bg-indigo-400" />
                    <div className="flex flex-wrap items-center justify-between gap-1.5">
                      <div className="flex items-center gap-1.5">
                        <span className="rounded border border-white/[0.08] bg-[#0B0B0D] px-1.5 py-0.5 font-mono text-[10px] text-[#F4F4F5]">
                          {entry.action}
                        </span>
                        <span className="font-mono text-[11px] text-indigo-300">
                          {entry.alert_id}
                        </span>
                      </div>
                      <span className="rounded bg-white/[0.04] px-1.5 py-0.5 font-mono text-[10px] text-[#A1A1AA]">
                        {entry.triggered_by} • {entry.status}
                      </span>
                    </div>
                    <p className="mt-1 text-[11px] leading-snug text-[#A1A1AA]">
                      {entry.message}
                    </p>
                  </div>
                ))}
              </div>
            )}
          </div>
        </div>
      </div>
    </section>
  );
}
