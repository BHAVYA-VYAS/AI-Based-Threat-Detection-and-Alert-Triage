"use client";

import { useEffect, useState } from "react";
import {
  AlertTriangle,
  Bell,
  Bot,
  Check,
  CheckCircle2,
  ChevronDown,
  ChevronRight,
  Copy,
  Download,
  ExternalLink,
  FileCode2,
  FileWarning,
  History,
  Loader2,
  Play,
  RotateCcw,
  Send,
  ShieldBan,
  ShieldCheck,
  Ticket,
} from "lucide-react";
import { toast } from "sonner";

import {
  askCopilot,
  executeSoarAction,
  fetchAlertInvestigations,
  fetchCopilotHistory,
  fetchSoarLogs,
  updateAlertReview,
  type AlertInput,
  type AnalystFeedback,
  type CopilotMessage,
  type InvestigationSnapshot,
  type ReviewStatus,
  type SOARActionType,
  type SOARAuditEntry,
  type SocPolicies,
  type TriageResponse,
  type Verdict,
} from "@/lib/api";
import {
  downloadMarkdownFile,
  generateAlertForensicMarkdown,
  generateDefenseRules,
} from "@/lib/defenseRules";
import { cn, formatTimestamp, getSlaStatus, toOcsfFinding } from "@/lib/utils";

interface InvestigationViewTabProps {
  alert: AlertInput;
  triageResult: TriageResponse | null;
  loading: boolean;
  error: string | null;
  policies?: SocPolicies;
  reinvestigateBanner?: { alertId: string; runNumber: number } | null;
  initialViewArchived?: boolean;
  onRunTriage: (alert: AlertInput) => void;
  onAlertReviewUpdated?: (
    alertId: string,
    review_status: ReviewStatus,
    analyst_feedback: AnalystFeedback | null,
    reviewed_at: string | null
  ) => void;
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
  triageResult: liveTriageResult,
  loading,
  error,
  policies,
  reinvestigateBanner,
  initialViewArchived = false,
  onRunTriage,
  onAlertReviewUpdated,
}: InvestigationViewTabProps) {
  const [soarBusy, setSoarBusy] = useState<SOARActionType | null>(null);
  const [soarLogs, setSoarLogs] = useState<SOARAuditEntry[]>([]);
  const [manualSoarMs, setManualSoarMs] = useState<number | null>(null);
  const [telemetryMode, setTelemetryMode] = useState<"structured" | "raw" | "ocsf">(
    "structured"
  );
  const [copiedKey, setCopiedKey] = useState<string | null>(null);
  const [reviewBusy, setReviewBusy] = useState(false);

  const [copilotHistory, setCopilotHistory] = useState<CopilotMessage[]>([]);
  const [copilotInput, setCopilotInput] = useState("");
  const [copilotBusy, setCopilotBusy] = useState(false);

  const [showDefenseRules, setShowDefenseRules] = useState(false);
  const [defenseTab, setDefenseTab] = useState<"nginx" | "modsecurity" | "sigma">("nginx");
  const [showRawIntelJson, setShowRawIntelJson] = useState(false);
  const [quickOutcome, setQuickOutcome] = useState<
    "true_positive" | "false_positive" | "escalated" | "benign"
  >("true_positive");
  const [snapshots, setSnapshots] = useState<InvestigationSnapshot[]>([]);
  const [selectedSnapshot, setSelectedSnapshot] = useState<InvestigationSnapshot | null>(null);

  const triageResult = selectedSnapshot ? selectedSnapshot.triage_snapshot : liveTriageResult;

  const reviewStatus: ReviewStatus = alert.review_status || "open";
  const isInHistory = ["investigated", "resolved", "false_positive", "contained"].includes(
    reviewStatus
  );
  const analystFeedback: AnalystFeedback | null = alert.analyst_feedback ?? null;
  const sla = getSlaStatus(alert.severity, alert.timestamp, reviewStatus);

  const sip =
    triageResult?.threat_intel?.ip ||
    String(alert.raw_payload.sip || alert.raw_payload.src_ip || "").trim() ||
    undefined;

  useEffect(() => {
    setSelectedSnapshot(null);
  }, [alert.alert_id]);

  useEffect(() => {
    setManualSoarMs(null);
    fetchSoarLogs(8)
      .then((res) => setSoarLogs(res.logs))
      .catch(() => {
        // Backend offline
      });
    fetchCopilotHistory(alert.alert_id)
      .then((msgs) => setCopilotHistory(msgs))
      .catch(() => setCopilotHistory([]));
    fetchAlertInvestigations(alert.alert_id)
      .then((res) => {
        setSnapshots(res.snapshots);
        if (initialViewArchived && !liveTriageResult && res.snapshots.length > 0) {
          setSelectedSnapshot(res.snapshots[0]);
        }
      })
      .catch(() => setSnapshots([]));
  }, [alert.alert_id, liveTriageResult?.alert_id, alert.review_status, initialViewArchived]);

  async function handleAskCopilot(e: React.FormEvent) {
    e.preventDefault();
    const q = copilotInput.trim();
    if (!q || copilotBusy) return;
    setCopilotBusy(true);
    try {
      const res = await askCopilot(alert.alert_id, q);
      setCopilotHistory((prev) => [...prev, res.user, res.assistant]);
      setCopilotInput("");
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "Copilot request failed");
    } finally {
      setCopilotBusy(false);
    }
  }

  function copyText(label: string, value: string) {
    void navigator.clipboard?.writeText(value);
    setCopiedKey(label);
    toast.success(`Copied ${label}`);
    setTimeout(() => setCopiedKey(null), 1500);
  }

  async function handleSoar(action: SOARActionType) {
    if (
      action === "block_ip" &&
      policies?.require_approval_block_ip === "true" &&
      !window.confirm(`Confirm firewall block for source IP ${sip || "unknown"}?`)
    ) {
      return;
    }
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
      if (typeof res.duration_ms === "number") {
        setManualSoarMs(res.duration_ms);
      }
      toast.success(res.audit_entry.message);
      const updated = await fetchSoarLogs(8);
      setSoarLogs(updated.logs);
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "SOAR action failed.");
    } finally {
      setSoarBusy(null);
    }
  }

  async function handleReviewUpdate(payload: {
    review_status?: ReviewStatus;
    analyst_feedback?: AnalystFeedback;
  }) {
    setReviewBusy(true);
    try {
      const updated = await updateAlertReview(alert.alert_id, payload);
      onAlertReviewUpdated?.(
        alert.alert_id,
        updated.review_status,
        updated.analyst_feedback,
        updated.reviewed_at
      );
      toast.success(
        `Case ${alert.alert_id} updated (${updated.review_status.replace("_", " ")})`
      );
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "Failed to update case.");
    } finally {
      setReviewBusy(false);
    }
  }

  const intel = triageResult?.threat_intel;
  const intelMeta = parseIntelMetadata(intel?.summary);
  const prov = alert.provenance;
  const rawIntelJson = intel?.raw_intel_json ?? prov?.raw_intel_json ?? null;
  const provCountry = intel?.country_code ?? prov?.country_code ?? alert.country_code ?? null;
  const provIsp = intel?.isp ?? prov?.isp ?? null;
  const provDomain = intel?.domain ?? prov?.domain ?? null;
  const provUsageType = intel?.usage_type ?? prov?.usage_type ?? null;
  const provTotalReports = intel?.total_reports ?? prov?.total_reports ?? null;
  const provLastReported = intel?.last_reported_at ?? prov?.last_reported_at ?? null;
  const provFetchedAt = intel?.intel_fetched_at ?? prov?.intel_fetched_at ?? null;
  const provFeedName = prov?.intel_feed_name ?? null;
  const provFeedUrl = prov?.intel_feed_url ?? null;
  const isSafeHttpsUrl = Boolean(provFeedUrl && provFeedUrl.startsWith("https://"));
  const isPublicRoutableIp = Boolean(
    sip &&
      !alert.is_demo &&
      !intel?.is_private &&
      intel?.source !== "demo_intel" &&
      !/^(127\.|10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|203\.0\.113\.|198\.51\.100\.|192\.0\.2\.|::1$)/.test(
        sip
      )
  );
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
      <div className="flex flex-wrap items-center justify-between gap-4 rounded-[3px] border border-zinc-800 bg-[#0f1115] p-5">
        <div className="space-y-1.5">
          <div className="flex flex-wrap items-center gap-2 text-xs text-[#A1A1AA]">
            <span className="font-mono font-medium text-[#F4F4F5]">{alert.alert_id}</span>
            {alert.is_demo ? (
              <span className="inline-flex items-center rounded-full border border-indigo-500/40 bg-indigo-500/15 px-2 py-0.5 text-[10px] font-semibold uppercase text-indigo-300">
                DEMO
              </span>
            ) : (
              alert.is_live && (
                <span className="inline-flex items-center gap-1 rounded-full border border-rose-500/40 bg-rose-500/15 px-2 py-0.5 text-[10px] font-semibold uppercase text-rose-300">
                  <span className="h-1.5 w-1.5 animate-pulse rounded-full bg-rose-400" />
                  LIVE
                </span>
              )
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
          {alert.mitre_techniques && alert.mitre_techniques.length > 0 && (
            <div className="flex flex-wrap gap-1.5 pt-0.5">
              {alert.mitre_techniques.map((m) => (
                <span
                  key={m.technique_id}
                  className="rounded border border-indigo-500/30 bg-indigo-500/10 px-2 py-0.5 font-mono text-[10px] text-indigo-200"
                >
                  {m.technique_id} • {m.technique_name}
                </span>
              ))}
            </div>
          )}
          <div className="flex flex-wrap items-center gap-2 pt-1">
            <span
              className={cn(
                "rounded border px-2 py-0.5 font-mono text-[11px] tabular-nums",
                sla.tone === "breach" &&
                  "border-rose-500/40 bg-rose-500/15 text-rose-300",
                sla.tone === "warn" &&
                  "border-amber-500/40 bg-amber-500/15 text-amber-300",
                sla.tone === "closed" &&
                  "border-emerald-500/30 bg-emerald-500/10 text-emerald-300",
                sla.tone === "ok" &&
                  "border-zinc-800 bg-[#09090b] text-[#A1A1AA]"
              )}
            >
              {sla.label}
            </span>

            <select
              aria-label="Case status"
              disabled={reviewBusy}
              value={reviewStatus}
              onChange={(e) =>
                void handleReviewUpdate({
                  review_status: e.target.value as ReviewStatus,
                })
              }
              className="rounded-[2px] border border-zinc-700 bg-[#09090b] px-2.5 py-1 text-xs text-[#F4F4F5] focus:border-indigo-500/50 focus:outline-none"
            >
              <option value="open">Open</option>
              <option value="investigating">Investigating</option>
              <option value="investigated">Investigated</option>
              <option value="contained">Contained</option>
              <option value="resolved">Resolved</option>
              <option value="false_positive">False Positive</option>
            </select>

            <button
              type="button"
              disabled={reviewBusy}
              onClick={() =>
                void handleReviewUpdate({
                  analyst_feedback: "confirmed_tp",
                  review_status: reviewStatus === "open" ? "investigating" : reviewStatus,
                })
              }
              className={cn(
                "rounded-[2px] border px-2.5 py-1 text-xs font-medium transition-colors duration-150",
                analystFeedback === "confirmed_tp"
                  ? "border-rose-500/50 bg-rose-500/20 text-rose-200"
                  : "border-zinc-800 bg-[#09090b] text-[#A1A1AA] hover:text-[#F4F4F5]"
              )}
            >
              Confirm TP
            </button>

            <button
              type="button"
              disabled={reviewBusy}
              onClick={() =>
                void handleReviewUpdate({
                  analyst_feedback: "overridden_fp",
                  review_status: "false_positive",
                })
              }
              className={cn(
                "rounded-[2px] border px-2.5 py-1 text-xs font-medium transition-colors duration-150",
                analystFeedback === "overridden_fp"
                  ? "border-emerald-500/50 bg-emerald-500/20 text-emerald-200"
                  : "border-zinc-800 bg-[#09090b] text-[#A1A1AA] hover:text-[#F4F4F5]"
              )}
            >
              Override FP
            </button>

            {isInHistory ? (
              <button
                type="button"
                disabled={reviewBusy}
                onClick={() =>
                  void handleReviewUpdate({
                    review_status: "open",
                  })
                }
                className="inline-flex items-center gap-1 rounded-[2px] border border-amber-500/40 bg-amber-500/10 px-2.5 py-1 text-xs font-medium text-amber-200 transition-colors duration-150 hover:bg-amber-500/20 disabled:opacity-50"
              >
                <RotateCcw className="h-3 w-3" />
                Reopen to Queue
              </button>
            ) : (
              <div className="inline-flex items-center gap-1">
                <select
                  aria-label="Investigation outcome"
                  value={quickOutcome}
                  onChange={(e) =>
                    setQuickOutcome(
                      e.target.value as
                        | "true_positive"
                        | "false_positive"
                        | "escalated"
                        | "benign"
                    )
                  }
                  className="rounded-[2px] border border-zinc-800 bg-[#09090b] px-2 py-1 text-xs text-[#A1A1AA] focus:border-emerald-500/50 focus:outline-none"
                >
                  <option value="true_positive">True Positive</option>
                  <option value="false_positive">False Positive</option>
                  <option value="escalated">Escalated</option>
                  <option value="benign">Benign</option>
                </select>
                <button
                  type="button"
                  disabled={reviewBusy}
                  onClick={() => {
                    const targetStatus: ReviewStatus =
                      quickOutcome === "false_positive" || quickOutcome === "benign"
                        ? "false_positive"
                        : quickOutcome === "true_positive"
                          ? "resolved"
                          : "investigated";
                    const feedback: AnalystFeedback | undefined =
                      quickOutcome === "true_positive"
                        ? "confirmed_tp"
                        : quickOutcome === "false_positive" || quickOutcome === "benign"
                          ? "overridden_fp"
                          : undefined;
                    void handleReviewUpdate({
                      review_status: targetStatus,
                      analyst_feedback: feedback,
                    });
                  }}
                  className="inline-flex items-center gap-1 rounded-[2px] border border-emerald-500/40 bg-emerald-500/15 px-2.5 py-1 text-xs font-medium text-emerald-200 transition-colors duration-150 hover:bg-emerald-500/25 disabled:opacity-50"
                >
                  <Check className="h-3 w-3" />
                  Mark Investigated → History
                </button>
              </div>
            )}
          </div>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <button
            type="button"
            onClick={() =>
              downloadMarkdownFile(
                `${alert.alert_id}-forensic-report.md`,
                generateAlertForensicMarkdown(alert, triageResult)
              )
            }
            className="inline-flex items-center gap-1.5 rounded-[2px] border border-zinc-700 bg-[#09090b] px-3 py-2 text-xs font-medium text-[#F4F4F5] hover:border-indigo-500/40"
          >
            <Download className="h-3.5 w-3.5" />
            Export .md
          </button>

          <button
            type="button"
            disabled={loading}
            onClick={() => {
              setSelectedSnapshot(null);
              onRunTriage(alert);
            }}
            className="inline-flex items-center gap-2 rounded-[2px] bg-[#F4F4F5] px-4 py-2 text-xs font-semibold text-[#09090B] transition-all duration-150 hover:bg-white disabled:cursor-not-allowed disabled:opacity-60"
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
      </div>

      {/* Re-investigate Info Banner */}
      {reinvestigateBanner &&
        reinvestigateBanner.alertId === alert.alert_id &&
        !liveTriageResult &&
        !selectedSnapshot && (
          <div className="flex flex-wrap items-center justify-between gap-2 rounded-[3px] border border-indigo-500/35 bg-indigo-500/10 px-4 py-2.5 text-xs text-indigo-200">
            <div className="flex items-center gap-2 font-mono">
              <History className="h-3.5 w-3.5 text-indigo-300" />
              <span>
                Previous investigation archived (Run #{reinvestigateBanner.runNumber}) — click{" "}
                <strong className="text-white">Run Triage</strong> to re-analyze.
              </span>
            </div>
            {snapshots.length > 0 && (
              <button
                type="button"
                onClick={() => setSelectedSnapshot(snapshots[0])}
                className="rounded-[2px] border border-indigo-400/40 bg-[#09090b] px-2.5 py-1 font-mono text-[11px] text-indigo-200 hover:bg-indigo-500/20"
              >
                Inspect Run #{snapshots[0].run_number}
              </button>
            )}
          </div>
        )}

      {/* Previous Investigations Switcher */}
      {snapshots.length > 0 && (
        <div className="flex flex-wrap items-center justify-between gap-2 rounded-[3px] border border-zinc-800 bg-[#0f1115] px-4 py-2.5">
          <div className="flex flex-wrap items-center gap-1.5">
            <span className="inline-flex items-center gap-1.5 font-mono text-[11px] uppercase tracking-wider text-zinc-400">
              <History className="h-3.5 w-3.5 text-indigo-400" />
              Previous Investigations ({snapshots.length})
            </span>

            <button
              type="button"
              onClick={() => setSelectedSnapshot(null)}
              className={cn(
                "ml-1 rounded-[2px] border px-2 py-0.5 font-mono text-[11px] transition-colors",
                selectedSnapshot === null
                  ? "border-indigo-500/50 bg-indigo-500/15 text-indigo-200"
                  : "border-zinc-800 bg-[#09090b] text-zinc-400 hover:text-zinc-200"
              )}
            >
              Current Live State
            </button>

            {snapshots.map((snap) => {
              const active = selectedSnapshot?.id === snap.id;
              return (
                <button
                  key={snap.id}
                  type="button"
                  onClick={() => setSelectedSnapshot(snap)}
                  className={cn(
                    "inline-flex items-center gap-1.5 rounded-[2px] border px-2 py-0.5 font-mono text-[11px] tabular-nums transition-colors",
                    active
                      ? "border-amber-500/50 bg-amber-500/15 text-amber-200"
                      : "border-zinc-800 bg-[#09090b] text-zinc-400 hover:text-zinc-200"
                  )}
                >
                  <span>Run #{snap.run_number}</span>
                  <span className="text-zinc-500">·</span>
                  <span className="uppercase">{snap.status_outcome.replace("_", " ")}</span>
                  {snap.verdict && (
                    <>
                      <span className="text-zinc-500">·</span>
                      <span className="uppercase">{snap.verdict.replace("_", " ")}</span>
                    </>
                  )}
                </button>
              );
            })}
          </div>
        </div>
      )}

      {/* Archived Snapshot Read-Only Banner */}
      {selectedSnapshot && (
        <div className="flex flex-wrap items-center justify-between gap-2 rounded-[3px] border border-amber-500/40 bg-amber-500/10 px-4 py-2.5 text-xs text-amber-200">
          <div className="flex flex-wrap items-center gap-2 font-mono">
            <span className="rounded-[2px] border border-amber-500/40 bg-[#09090b] px-1.5 py-0.5 text-[10px] font-semibold uppercase text-amber-300">
              ARCHIVED SNAPSHOT
            </span>
            <span>
              Run #{selectedSnapshot.run_number} · Outcome:{" "}
              {selectedSnapshot.status_outcome.replace("_", " ").toUpperCase()} · Archived{" "}
              {formatTimestamp(selectedSnapshot.archived_at)}
            </span>
            {selectedSnapshot.analyst_note && (
              <span className="text-amber-100/80">· Note: {selectedSnapshot.analyst_note}</span>
            )}
          </div>
          <button
            type="button"
            onClick={() => setSelectedSnapshot(null)}
            className="rounded-[2px] border border-amber-400/40 bg-[#09090b] px-2.5 py-1 font-mono text-[11px] text-amber-200 hover:bg-amber-500/20"
          >
            Return to Current Live State
          </button>
        </div>
      )}

      {/* 4-Step Pipeline Stepper Bar */}
      <div className="rounded-[3px] border border-zinc-800 bg-[#0f1115] px-5 py-3.5">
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
                    "border-zinc-700 bg-[#09090b] text-[#71717A]"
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

        {/* Per-Stage Execution Trace Bar */}
        {triageResult?.stage_timings && (
          <div className="mt-3 flex flex-wrap items-center gap-2 border-t border-zinc-800/80 pt-2.5 font-mono text-[11px] tabular-nums text-[#A1A1AA]">
            <span className="text-[#71717A]">Trace:</span>
            <span className="rounded border border-zinc-800/80 bg-[#09090b] px-2 py-0.5">
              XGBoost {triageResult.stage_timings.stage1_ms.toFixed(1)}ms
            </span>
            <span className="rounded border border-zinc-800/80 bg-[#09090b] px-2 py-0.5">
              AbuseIPDB {triageResult.stage_timings.intel_ms.toFixed(1)}ms
            </span>
            <span className="rounded border border-zinc-800/80 bg-[#09090b] px-2 py-0.5">
              Gemini {triageResult.stage_timings.llm_ms.toFixed(0)}ms
            </span>
            <span className="rounded border border-zinc-800/80 bg-[#09090b] px-2 py-0.5">
              Verifier {triageResult.stage_timings.verifier_ms.toFixed(1)}ms
            </span>
            {(manualSoarMs !== null || triageResult.stage_timings.soar_ms > 0) && (
              <span className="rounded border border-zinc-800/80 bg-[#09090b] px-2 py-0.5">
                SOAR / Discord{" "}
                {(manualSoarMs ?? triageResult.stage_timings.soar_ms).toFixed(0)}ms
              </span>
            )}
            <span className="ml-auto text-[#F4F4F5]">
              Total {triageResult.stage_timings.total_ms.toFixed(0)}ms
            </span>
          </div>
        )}
      </div>

      {error && (
        <div className="flex items-start gap-2.5 rounded-[3px] border border-rose-500/35 bg-rose-500/10 p-4 text-xs text-rose-200">
          <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0 text-rose-400" />
          <span>{error}</span>
        </div>
      )}

      {triageResult?.abstention_reason && (
        <div className="flex items-start gap-3 rounded-[3px] border border-amber-500/40 bg-amber-500/10 p-4 text-xs text-amber-100">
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
          <div className="rounded-[3px] border border-zinc-800 bg-[#0f1115] p-5">
            <div className="flex items-center justify-between gap-2">
              <div className="flex items-center gap-2">
                <h3 className="text-xs font-semibold uppercase tracking-wider text-[#A1A1AA]">
                  Stage 2 AI Triage — Verdict &amp; Reasoning
                </h3>
                <span className="rounded-[2px] border border-indigo-500/30 bg-indigo-500/10 px-1.5 py-0.5 font-mono text-[10px] uppercase text-indigo-300">
                  AI Narrative
                </span>
              </div>
              {triageResult && (
                <span className="rounded-[2px] border border-zinc-800 bg-[#09090b] px-2 py-0.5 font-mono text-[11px] text-[#71717A]">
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
              <div className="mt-4 rounded-[2px] border border-dashed border-zinc-700 bg-[#09090b] p-5 text-center text-xs text-[#71717A]">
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

                  <span className="rounded-[2px] border border-zinc-800 bg-[#09090b] px-2.5 py-1 font-mono text-xs tabular-nums text-[#F4F4F5]">
                    Stage 1: {(triageResult.stage1_score * 100).toFixed(1)}%
                  </span>

                  <span className="rounded-[2px] border border-zinc-800 bg-[#09090b] px-2.5 py-1 font-mono text-xs tabular-nums text-[#F4F4F5]">
                    Conf: {(triageResult.confidence * 100).toFixed(0)}%
                  </span>

                  <span
                    className={cn(
                      "rounded-[2px] border px-2.5 py-1 font-mono text-xs tabular-nums",
                      triageResult.verification_passed
                        ? "border-emerald-500/30 bg-emerald-500/10 text-emerald-300"
                        : "border-rose-500/35 bg-rose-500/10 text-rose-300"
                    )}
                  >
                    Verified {triageResult.verified_count}/
                    {triageResult.cited_evidence.length}
                  </span>
                </div>

                <div className="rounded-[2px] border border-zinc-800/80 bg-[#09090b] p-3.5 text-sm leading-relaxed text-[#F4F4F5]">
                  {triageResult.explanation}
                </div>
              </div>
            )}
          </div>

          {/* Cited Evidence Grid */}
          {triageResult && (
            <div className="rounded-[3px] border border-zinc-800 bg-[#0f1115] p-5">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <h3 className="text-xs font-semibold uppercase tracking-wider text-[#A1A1AA]">
                  Cited Evidence ({triageResult.cited_evidence.length})
                </h3>
                {(triageResult.verdict === "true_positive" ||
                  alert.severity === "critical" ||
                  alert.severity === "high") && (
                  <button
                    type="button"
                    onClick={() => setShowDefenseRules((v) => !v)}
                    className="inline-flex items-center gap-1.5 rounded-[2px] border border-indigo-500/35 bg-indigo-500/10 px-2.5 py-1 text-[11px] font-medium text-indigo-200 hover:bg-indigo-500/20"
                  >
                    <FileCode2 className="h-3.5 w-3.5" />
                    {showDefenseRules ? "Hide Defense Rules" : "Generate Defense Rule"}
                  </button>
                )}
              </div>
              <div className="mt-3 grid gap-2.5 sm:grid-cols-2">
                {triageResult.cited_evidence.map((item, idx) => (
                  <div
                    key={`${item.field}-${idx}`}
                    className={cn(
                      "rounded-[2px] border p-3 text-xs transition-colors duration-150",
                      item.verified
                        ? "border-emerald-500/25 bg-[#09090b]"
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
                    <div className="mt-1.5 truncate rounded border border-zinc-800/80 bg-[#09090B] px-2 py-1 font-mono text-[11px] text-[#F4F4F5]">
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

          {/* One-Click Defense Rule Snippets */}
          {showDefenseRules && (
            <div className="rounded-[3px] border border-zinc-800 bg-[#0f1115] p-5">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <h3 className="text-xs font-semibold uppercase tracking-wider text-[#A1A1AA]">
                  Inert Defense Rule Snippets
                </h3>
                <div className="inline-flex rounded-[2px] border border-zinc-800 bg-[#09090b] p-0.5 text-[11px]">
                  {(["nginx", "modsecurity", "sigma"] as const).map((tab) => (
                    <button
                      key={tab}
                      type="button"
                      onClick={() => setDefenseTab(tab)}
                      className={cn(
                        "rounded-[2px] px-2.5 py-1 font-medium capitalize",
                        defenseTab === tab
                          ? "bg-white/[0.1] text-[#F4F4F5]"
                          : "text-[#71717A] hover:text-[#A1A1AA]"
                      )}
                    >
                      {tab}
                    </button>
                  ))}
                </div>
              </div>
              <pre className="mt-3 overflow-x-auto rounded-[2px] border border-zinc-800/80 bg-[#09090b] p-3.5 font-mono text-[11px] text-emerald-200/90">
                {generateDefenseRules(alert)[defenseTab]}
              </pre>
              <div className="mt-2 flex justify-end">
                <button
                  type="button"
                  onClick={() =>
                    copyText(
                      `${defenseTab} rule`,
                      generateDefenseRules(alert)[defenseTab]
                    )
                  }
                  className="inline-flex items-center gap-1 rounded-[2px] border border-zinc-800 bg-[#09090b] px-2.5 py-1 text-[11px] text-[#A1A1AA] hover:text-[#F4F4F5]"
                >
                  <Copy className="h-3 w-3" />
                  Copy Rule
                </button>
              </div>
            </div>
          )}

          {/* Raw Telemetry Inspector */}
          <div className="rounded-[3px] border border-zinc-800 bg-[#0f1115] p-5">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <h3 className="text-xs font-semibold uppercase tracking-wider text-[#A1A1AA]">
                Telemetry Inspector
              </h3>
              <div className="flex items-center gap-2">
                <div className="inline-flex rounded-[2px] border border-zinc-800 bg-[#09090b] p-0.5 text-[11px]">
                  <button
                    type="button"
                    onClick={() => setTelemetryMode("structured")}
                    className={cn(
                      "rounded-[2px] px-2.5 py-1 font-medium transition-colors duration-150",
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
                      "rounded-[2px] px-2.5 py-1 font-medium transition-colors duration-150",
                      telemetryMode === "raw"
                        ? "bg-white/[0.1] text-[#F4F4F5]"
                        : "text-[#71717A] hover:text-[#A1A1AA]"
                    )}
                  >
                    Raw JSON
                  </button>
                  <button
                    type="button"
                    onClick={() => setTelemetryMode("ocsf")}
                    className={cn(
                      "rounded-[2px] px-2.5 py-1 font-medium transition-colors duration-150",
                      telemetryMode === "ocsf"
                        ? "bg-white/[0.1] text-[#F4F4F5]"
                        : "text-[#71717A] hover:text-[#A1A1AA]"
                    )}
                  >
                    OCSF JSON
                  </button>
                </div>
                <button
                  type="button"
                  onClick={() =>
                    copyText(
                      telemetryMode === "ocsf" ? "OCSF JSON" : "JSON",
                      JSON.stringify(
                        telemetryMode === "ocsf"
                          ? toOcsfFinding(alert, triageResult)
                          : alert.raw_payload,
                        null,
                        2
                      )
                    )
                  }
                  className="inline-flex items-center gap-1 rounded-[2px] border border-zinc-800 bg-[#09090b] px-2.5 py-1 text-[11px] text-[#A1A1AA] hover:text-[#F4F4F5]"
                >
                  <Copy className="h-3 w-3" />
                  Copy {telemetryMode === "ocsf" ? "OCSF" : "JSON"}
                </button>
              </div>
            </div>

            {telemetryMode === "structured" ? (
              <dl className="mt-3 divide-y divide-zinc-800/80 rounded-[2px] border border-zinc-800/80 bg-[#09090b] text-xs">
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
            ) : telemetryMode === "ocsf" ? (
              <pre className="mt-3 max-h-[380px] overflow-auto rounded-[2px] border border-zinc-800/80 bg-[#09090b] p-3.5 font-mono text-[11px] leading-relaxed text-emerald-200/90">
                {JSON.stringify(toOcsfFinding(alert, triageResult), null, 2)}
              </pre>
            ) : (
              <pre className="mt-3 max-h-[380px] overflow-auto rounded-[2px] border border-zinc-800/80 bg-[#09090b] p-3.5 font-mono text-[11px] leading-relaxed text-indigo-200/90">
                {JSON.stringify(alert.raw_payload, null, 2)}
              </pre>
            )}
          </div>
        </div>

        {/* Right Column (~40%) */}
        <div className="space-y-5 lg:col-span-5">
          {/* Threat Intel Card */}
          <div className="rounded-[3px] border border-zinc-800 bg-[#0f1115] p-5">
            <div className="flex items-center justify-between gap-2">
              <h3 className="text-xs font-semibold uppercase tracking-wider text-[#A1A1AA]">
                Threat Intel Enrichment
              </h3>
              {intel && (
                <span className="rounded border border-zinc-800 bg-[#09090b] px-2 py-0.5 font-mono text-[10px] uppercase text-[#A1A1AA]">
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
                        ? "border-zinc-700 bg-[#09090b] text-[#A1A1AA]"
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

                <div className="grid grid-cols-3 gap-2 rounded-[2px] border border-zinc-800/80 bg-[#09090b] p-2.5 text-[11px]">
                  <div>
                    <div className="text-[#71717A]">Reports</div>
                    <div className="mt-0.5 font-mono tabular-nums text-[#F4F4F5]">
                      {provTotalReports !== null && provTotalReports !== undefined
                        ? provTotalReports
                        : intelMeta.reports}
                    </div>
                  </div>
                  <div>
                    <div className="text-[#71717A]">Country</div>
                    <div className="mt-0.5 font-mono text-[#F4F4F5]">
                      {provCountry || intelMeta.country}
                    </div>
                  </div>
                  <div>
                    <div className="text-[#71717A]">ISP</div>
                    <div
                      className="mt-0.5 truncate font-mono text-[#F4F4F5]"
                      title={provIsp || intelMeta.isp}
                    >
                      {provIsp || intelMeta.isp}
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

          {/* Source Provenance & Raw API Proof Card */}
          <div className="rounded-[3px] border border-zinc-800 bg-[#0f1115] p-5">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="flex items-center gap-2">
                <h3 className="text-xs font-semibold uppercase tracking-wider text-[#A1A1AA]">
                  Source Provenance &amp; Raw API Proof
                </h3>
                <span className="rounded-[2px] border border-emerald-500/30 bg-emerald-500/10 px-1.5 py-0.5 font-mono text-[10px] uppercase text-emerald-300">
                  External Raw Data
                </span>
              </div>
              {isPublicRoutableIp && sip && (
                <a
                  href={`https://www.abuseipdb.com/check/${encodeURIComponent(sip)}`}
                  target="_blank"
                  rel="noopener noreferrer"
                  className="inline-flex items-center gap-1 rounded-[2px] border border-zinc-700 bg-[#09090b] px-2 py-1 font-mono text-[11px] text-[#F4F4F5] hover:border-zinc-500 hover:bg-zinc-900"
                >
                  Verify on AbuseIPDB
                  <ExternalLink className="h-3 w-3 text-[#A1A1AA]" />
                </a>
              )}
            </div>

            <dl className="mt-3 grid grid-cols-2 gap-x-4 gap-y-2 rounded-[2px] border border-zinc-800/80 bg-[#09090b] p-3 text-[11px]">
              <div>
                <dt className="text-[#71717A]">Feed Source</dt>
                <dd className="mt-0.5 truncate font-mono text-[#F4F4F5]" title={provFeedName || "—"}>
                  {provFeedName || (alert.is_demo ? "RFC 5737 Demo" : alert.is_live ? "Live Ingest" : "SecAlertBench")}
                </dd>
              </div>
              <div>
                <dt className="text-[#71717A]">Feed URL</dt>
                <dd className="mt-0.5 truncate font-mono">
                  {isSafeHttpsUrl && provFeedUrl ? (
                    <a
                      href={provFeedUrl}
                      target="_blank"
                      rel="noopener noreferrer"
                      className="inline-flex items-center gap-1 text-sky-400 hover:underline"
                      title={provFeedUrl}
                    >
                      {provFeedUrl.replace(/^https:\/\//, "")}
                      <ExternalLink className="h-2.5 w-2.5 shrink-0" />
                    </a>
                  ) : (
                    <span className="text-[#71717A]">—</span>
                  )}
                </dd>
              </div>
              <div>
                <dt className="text-[#71717A]">Fetched (UTC)</dt>
                <dd className="mt-0.5 font-mono tabular-nums text-[#F4F4F5]">
                  {provFetchedAt ? formatTimestamp(provFetchedAt) : "—"}
                </dd>
              </div>
              <div>
                <dt className="text-[#71717A]">Country / Reports</dt>
                <dd className="mt-0.5 font-mono tabular-nums text-[#F4F4F5]">
                  {isPublicRoutableIp
                    ? `${provCountry || "—"} · ${provTotalReports ?? "—"} reports`
                    : "N/A"}
                </dd>
              </div>
              <div>
                <dt className="text-[#71717A]">ISP</dt>
                <dd className="mt-0.5 truncate font-mono text-[#F4F4F5]" title={provIsp || "—"}>
                  {isPublicRoutableIp ? provIsp || "—" : "N/A"}
                </dd>
              </div>
              <div>
                <dt className="text-[#71717A]">Domain</dt>
                <dd className="mt-0.5 truncate font-mono text-[#F4F4F5]" title={provDomain || "—"}>
                  {isPublicRoutableIp ? provDomain || "—" : "N/A"}
                </dd>
              </div>
              <div>
                <dt className="text-[#71717A]">Usage Type</dt>
                <dd className="mt-0.5 truncate font-mono text-[#F4F4F5]" title={provUsageType || "—"}>
                  {isPublicRoutableIp ? provUsageType || "—" : "N/A"}
                </dd>
              </div>
              <div>
                <dt className="text-[#71717A]">Last Reported</dt>
                <dd className="mt-0.5 font-mono tabular-nums text-[#F4F4F5]">
                  {isPublicRoutableIp && provLastReported ? formatTimestamp(provLastReported) : "—"}
                </dd>
              </div>
            </dl>

            <div className="mt-3">
              <div className="flex items-center justify-between gap-2">
                <button
                  type="button"
                  onClick={() => setShowRawIntelJson((v) => !v)}
                  className="inline-flex items-center gap-1.5 rounded-[2px] border border-zinc-800 bg-[#09090b] px-2.5 py-1 font-mono text-[11px] text-[#A1A1AA] hover:text-[#F4F4F5]"
                >
                  {showRawIntelJson ? (
                    <ChevronDown className="h-3 w-3" />
                  ) : (
                    <ChevronRight className="h-3 w-3" />
                  )}
                  Raw API JSON
                </button>
                {rawIntelJson && (
                  <button
                    type="button"
                    onClick={() =>
                      copyText("Raw API JSON", JSON.stringify(rawIntelJson, null, 2))
                    }
                    className="inline-flex items-center gap-1 rounded-[2px] border border-zinc-800 bg-[#09090b] px-2.5 py-1 text-[11px] text-[#A1A1AA] hover:text-[#F4F4F5]"
                  >
                    <Copy className="h-3 w-3" />
                    Copy JSON
                  </button>
                )}
              </div>

              {showRawIntelJson && (
                <div className="mt-2">
                  {rawIntelJson ? (
                    <pre className="max-h-[240px] overflow-auto rounded-[2px] border border-zinc-800/80 bg-[#09090b] p-3 font-mono text-[11px] leading-relaxed text-emerald-200/90">
                      {JSON.stringify(rawIntelJson, null, 2)}
                    </pre>
                  ) : (
                    <p className="rounded-[2px] border border-zinc-800/80 bg-[#09090b] p-3 font-mono text-[11px] text-[#71717A]">
                      {isPublicRoutableIp
                        ? "Legacy row: run scripts/backfill_intel_proof.py to populate sanitized Raw API JSON proof."
                        : "No external AbuseIPDB API JSON for demo, local, or static benchmark alerts."}
                    </p>
                  )}
                </div>
              )}
            </div>
          </div>

          {/* SOAR Playbook Actions */}
          <div className="rounded-[3px] border border-zinc-800 bg-[#0f1115] p-5">
            <h3 className="text-xs font-semibold uppercase tracking-wider text-[#A1A1AA]">
              SOAR Playbook Actions
            </h3>
            <div className="mt-3 grid gap-2">
              <button
                type="button"
                disabled={soarBusy !== null}
                onClick={() => void handleSoar("block_ip")}
                className="flex items-center justify-between rounded-[2px] border border-rose-500/30 bg-rose-500/10 px-3.5 py-2 text-xs font-medium text-rose-200 transition-colors duration-150 hover:bg-rose-500/20 disabled:opacity-50"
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
                className="flex items-center justify-between rounded-[2px] border border-amber-500/30 bg-amber-500/10 px-3.5 py-2 text-xs font-medium text-amber-200 transition-colors duration-150 hover:bg-amber-500/20 disabled:opacity-50"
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
                className="flex items-center justify-between rounded-[2px] border border-indigo-500/30 bg-indigo-500/10 px-3.5 py-2 text-xs font-medium text-indigo-200 transition-colors duration-150 hover:bg-indigo-500/20 disabled:opacity-50"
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
          <div className="rounded-[3px] border border-zinc-800 bg-[#0f1115] p-5">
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
              <div className="mt-3.5 space-y-3 border-l border-zinc-800 pl-3.5">
                {soarLogs.map((entry, idx) => (
                  <div key={`${entry.timestamp}-${idx}`} className="relative text-xs">
                    <span className="absolute -left-[19px] top-1.5 h-2 w-2 rounded-full border border-[#09090B] bg-indigo-400" />
                    <div className="flex flex-wrap items-center justify-between gap-1.5">
                      <div className="flex items-center gap-1.5">
                        <span className="rounded border border-zinc-800 bg-[#09090b] px-1.5 py-0.5 font-mono text-[10px] text-[#F4F4F5]">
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

          {/* Follow-Up Case Copilot */}
          <div className="rounded-[3px] border border-zinc-800 bg-[#0f1115] p-5">
            <div className="flex items-center justify-between">
              <h3 className="flex items-center gap-1.5 text-xs font-semibold uppercase tracking-wider text-[#A1A1AA]">
                <Bot className="h-3.5 w-3.5 text-indigo-300" />
                Ask AI About This Alert
              </h3>
              <span className="font-mono text-[10px] text-[#71717A]">
                {copilotHistory.length} msgs
              </span>
            </div>

            {copilotHistory.length > 0 && (
              <div className="mt-3 max-h-56 space-y-2 overflow-y-auto pr-1 text-xs">
                {copilotHistory.map((m) => (
                  <div
                    key={m.id}
                    className={cn(
                      "rounded-[2px] border px-3 py-2",
                      m.role === "user"
                        ? "border-indigo-500/25 bg-indigo-500/10 text-indigo-100"
                        : "border-zinc-800/80 bg-[#09090b] text-[#F4F4F5]"
                    )}
                  >
                    <div className="mb-0.5 font-mono text-[10px] uppercase text-[#71717A]">
                      {m.role === "user" ? "Analyst" : "SOC Copilot"}
                    </div>
                    <p className="leading-relaxed">{m.content}</p>
                  </div>
                ))}
              </div>
            )}

            <form onSubmit={(e) => void handleAskCopilot(e)} className="mt-3 flex gap-2">
              <input
                type="text"
                value={copilotInput}
                onChange={(e) => setCopilotInput(e.target.value)}
                placeholder="Ask follow-up (e.g., What is the risk of this payload?)"
                className="flex-1 rounded-[2px] border border-zinc-800 bg-[#09090b] px-3 py-1.5 text-xs text-[#F4F4F5] placeholder:text-[#71717A] focus:border-indigo-500/50 focus:outline-none"
              />
              <button
                type="submit"
                disabled={copilotBusy || !copilotInput.trim()}
                className="inline-flex items-center gap-1 rounded-[2px] bg-[#F4F4F5] px-3 py-1.5 text-xs font-semibold text-[#09090B] hover:bg-white disabled:opacity-50"
              >
                {copilotBusy ? (
                  <Loader2 className="h-3.5 w-3.5 animate-spin" />
                ) : (
                  <Send className="h-3.5 w-3.5" />
                )}
              </button>
            </form>
          </div>
        </div>
      </div>
    </section>
  );
}
