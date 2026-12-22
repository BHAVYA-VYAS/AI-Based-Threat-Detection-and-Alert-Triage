"use client";

import { useEffect, useState } from "react";

import {
  executeSoarAction,
  fetchSoarLogs,
  type AlertInput,
  type SOARActionType,
  type SOARAuditEntry,
  type TriageResponse,
  type Verdict,
} from "@/lib/api";

interface InvestigationViewTabProps {
  alert: AlertInput;
  triageResult: TriageResponse | null;
  loading: boolean;
  error: string | null;
  onRunTriage: (alert: AlertInput) => void;
}

const VERDICT_STYLES: Record<Verdict, string> = {
  true_positive: "bg-red-500/15 text-red-300 border-red-500/40",
  false_positive: "bg-emerald-500/15 text-emerald-300 border-emerald-500/40",
  needs_human_review: "bg-amber-500/15 text-amber-300 border-amber-500/40",
  human_escalation: "bg-amber-500/20 text-amber-200 border-amber-400/50",
};

export function InvestigationViewTab({
  alert,
  triageResult,
  loading,
  error,
  onRunTriage,
}: InvestigationViewTabProps) {
  const [soarBusy, setSoarBusy] = useState<SOARActionType | null>(null);
  const [soarNotice, setSoarNotice] = useState<string | null>(null);
  const [soarLogs, setSoarLogs] = useState<SOARAuditEntry[]>([]);

  const sip =
    triageResult?.threat_intel?.ip ||
    String(alert.raw_payload.sip || alert.raw_payload.src_ip || "").trim() ||
    undefined;

  useEffect(() => {
    fetchSoarLogs(8)
      .then((res) => setSoarLogs(res.logs))
      .catch(() => {
        // Ignore if backend offline
      });
  }, [triageResult?.alert_id]);

  async function handleSoar(action: SOARActionType) {
    setSoarBusy(action);
    setSoarNotice(null);
    try {
      const res = await executeSoarAction({
        action,
        alert_id: alert.alert_id,
        sip,
        title: alert.title,
        verdict: triageResult?.verdict,
        details: triageResult?.explanation,
      });
      setSoarNotice(res.audit_entry.message);
      const updated = await fetchSoarLogs(8);
      setSoarLogs(updated.logs);
    } catch (err) {
      setSoarNotice(err instanceof Error ? err.message : "SOAR action failed.");
    } finally {
      setSoarBusy(null);
    }
  }

  const intel = triageResult?.threat_intel;

  return (
    <section className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-4 rounded-xl border border-slate-800 bg-surface-900 p-5">
        <div>
          <div className="flex items-center gap-2 text-xs text-slate-400">
            <span className="font-mono text-sky-300">{alert.alert_id}</span>
            {alert.is_live && (
              <span className="rounded-full border border-rose-500/50 bg-rose-500/20 px-2 py-0.5 text-[10px] font-bold uppercase text-rose-300">
                LIVE
              </span>
            )}
            <span>•</span>
            <span>{alert.source}</span>
            {alert.timestamp && (
              <>
                <span>•</span>
                <span>{alert.timestamp}</span>
              </>
            )}
          </div>
          <h2 className="mt-1 text-lg font-semibold text-slate-100">{alert.title}</h2>
        </div>

        <button
          type="button"
          disabled={loading}
          onClick={() => onRunTriage(alert)}
          className="rounded-lg bg-sky-600 px-4 py-2 text-sm font-medium text-white transition hover:bg-sky-500 disabled:cursor-not-allowed disabled:opacity-50"
        >
          {loading ? "Running 3-Stage Triage..." : "Run Triage"}
        </button>
      </div>

      {error && (
        <div className="rounded-xl border border-red-500/40 bg-red-500/10 p-4 text-sm text-red-200">
          {error}
        </div>
      )}

      {triageResult?.abstention_reason && (
        <div className="rounded-xl border border-amber-500/50 bg-amber-500/10 p-4 text-sm text-amber-200">
          <div className="font-semibold uppercase tracking-wide text-amber-300">
            Stage 3 Abstention Gate Triggered — Human Escalation Required
          </div>
          <p className="mt-1 text-amber-100/90">{triageResult.abstention_reason}</p>
        </div>
      )}

      {/* Threat Intel + SOAR Row */}
      <div className="grid gap-4 md:grid-cols-2">
        <div className="rounded-xl border border-slate-800 bg-surface-900 p-5">
          <div className="flex items-center justify-between gap-2">
            <h3 className="text-xs font-semibold uppercase tracking-wider text-slate-400">
              Threat Intel Enrichment (Source IP)
            </h3>
            {intel && (
              <span className="rounded border border-slate-700 bg-surface-950 px-2 py-0.5 font-mono text-[11px] text-slate-400">
                {intel.source}
              </span>
            )}
          </div>
          {intel ? (
            <div className="mt-3 space-y-2 text-xs">
              <div className="flex flex-wrap items-center gap-2">
                <span className="font-mono text-sm font-semibold text-sky-300">
                  {intel.ip}
                </span>
                <span
                  className={`rounded-full border px-2 py-0.5 text-[11px] ${
                    intel.is_private
                      ? "border-slate-600 bg-slate-800 text-slate-300"
                      : intel.abuse_confidence_score >= 50
                        ? "border-red-500/40 bg-red-500/15 text-red-300"
                        : "border-emerald-500/40 bg-emerald-500/10 text-emerald-300"
                  }`}
                >
                  {intel.is_private
                    ? "Private IP"
                    : `Abuse Score: ${intel.abuse_confidence_score}/100`}
                </span>
              </div>
              <p className="text-slate-300">{intel.summary}</p>
            </div>
          ) : (
            <p className="mt-3 text-xs text-slate-400">
              Run triage to enrich <code className="text-sky-300">sip</code> ({sip || "N/A"}).
            </p>
          )}
        </div>

        <div className="rounded-xl border border-slate-800 bg-surface-900 p-5">
          <h3 className="text-xs font-semibold uppercase tracking-wider text-slate-400">
            SOAR Response Actions
          </h3>
          <div className="mt-3 flex flex-wrap gap-2">
            <button
              type="button"
              disabled={soarBusy !== null}
              onClick={() => void handleSoar("block_ip")}
              className="rounded-lg border border-red-500/40 bg-red-500/15 px-3 py-1.5 text-xs font-medium text-red-200 transition hover:bg-red-500/25 disabled:opacity-50"
            >
              {soarBusy === "block_ip" ? "Blocking..." : "Block Source IP"}
            </button>
            <button
              type="button"
              disabled={soarBusy !== null}
              onClick={() => void handleSoar("escalate_ticket")}
              className="rounded-lg border border-amber-500/40 bg-amber-500/15 px-3 py-1.5 text-xs font-medium text-amber-200 transition hover:bg-amber-500/25 disabled:opacity-50"
            >
              {soarBusy === "escalate_ticket" ? "Creating..." : "Escalate Ticket"}
            </button>
            <button
              type="button"
              disabled={soarBusy !== null}
              onClick={() => void handleSoar("send_webhook")}
              className="rounded-lg border border-sky-500/40 bg-sky-500/15 px-3 py-1.5 text-xs font-medium text-sky-200 transition hover:bg-sky-500/25 disabled:opacity-50"
            >
              {soarBusy === "send_webhook" ? "Sending..." : "Notify Webhook"}
            </button>
          </div>
          {soarNotice && (
            <p className="mt-2.5 rounded-md border border-emerald-500/30 bg-emerald-500/10 px-3 py-1.5 text-xs text-emerald-200">
              {soarNotice}
            </p>
          )}
        </div>
      </div>

      <div className="grid gap-6 lg:grid-cols-2">
        <div className="rounded-xl border border-slate-800 bg-surface-900 p-5">
          <h3 className="text-sm font-semibold uppercase tracking-wider text-slate-400">
            Raw Alert Payload
          </h3>
          <pre className="mt-3 max-h-[540px] overflow-auto rounded-lg border border-slate-800 bg-surface-950 p-4 font-mono text-xs text-slate-300">
            {JSON.stringify(alert.raw_payload, null, 2)}
          </pre>
        </div>

        <div className="space-y-4 rounded-xl border border-slate-800 bg-surface-900 p-5">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <h3 className="text-sm font-semibold uppercase tracking-wider text-slate-400">
              3-Stage Triage Output
            </h3>
            {triageResult && (
              <span className="rounded-md border border-slate-700 bg-surface-950 px-2 py-0.5 font-mono text-[11px] text-slate-400">
                mode: {triageResult.pipeline_mode}
              </span>
            )}
          </div>

          {!triageResult ? (
            <p className="text-sm text-slate-400">
              Click <span className="font-medium text-slate-200">Run Triage</span> to execute
              Stage 1 (XGBoost) → Stage 2 (Gemini Analyst) → Stage 3 (Evidence Verifier).
            </p>
          ) : (
            <div className="space-y-4">
              <div className="flex flex-wrap items-center gap-2.5">
                <span
                  className={`rounded-full border px-3 py-1 text-xs font-semibold uppercase ${VERDICT_STYLES[triageResult.verdict]}`}
                >
                  {triageResult.verdict.replace(/_/g, " ")}
                </span>
                <span className="rounded-md border border-sky-500/40 bg-sky-500/10 px-2.5 py-1 text-xs text-sky-300">
                  Stage 1 XGBoost: {(triageResult.stage1_score * 100).toFixed(1)}%
                </span>
                <span className="rounded-md border border-slate-700 bg-surface-950 px-2.5 py-1 text-xs text-slate-300">
                  Confidence: {(triageResult.confidence * 100).toFixed(0)}%
                </span>
                <span
                  className={`rounded-md border px-2.5 py-1 text-xs ${
                    triageResult.verification_passed
                      ? "border-emerald-500/40 bg-emerald-500/10 text-emerald-300"
                      : "border-red-500/40 bg-red-500/10 text-red-300"
                  }`}
                >
                  {triageResult.verification_passed
                    ? `Verified (${triageResult.verified_count}/${triageResult.cited_evidence.length})`
                    : `Hallucination Detected (${triageResult.hallucinated_citations.length})`}
                </span>
              </div>

              <div className="rounded-lg border border-slate-800 bg-surface-950 p-3.5">
                <div className="text-[11px] font-semibold uppercase tracking-wider text-slate-400">
                  Stage 2 SOC Analyst Reasoning
                </div>
                <p className="mt-1.5 text-sm leading-relaxed text-slate-200">
                  {triageResult.explanation}
                </p>
              </div>

              <div className="space-y-2">
                <h4 className="text-xs font-semibold uppercase tracking-wider text-slate-400">
                  Cited Evidence ({triageResult.cited_evidence.length})
                </h4>
                <div className="space-y-2">
                  {triageResult.cited_evidence.map((item, idx) => (
                    <div
                      key={`${item.field}-${idx}`}
                      className={`rounded-lg border p-3 text-xs ${
                        item.verified
                          ? "border-emerald-500/30 bg-emerald-500/5"
                          : "border-red-500/40 bg-red-500/10"
                      }`}
                    >
                      <div className="flex flex-wrap items-center justify-between gap-2">
                        <div className="flex items-center gap-2">
                          <span
                            className={`font-semibold ${
                              item.verified ? "text-emerald-300" : "text-red-300"
                            }`}
                          >
                            {item.verified ? "✓ Verified" : "⚠ Hallucinated"}
                          </span>
                          <span className="font-mono text-sky-300">{item.field}</span>
                        </div>
                        <span className="max-w-full truncate font-mono text-slate-200">
                          {item.value}
                        </span>
                      </div>
                      <p className="mt-1.5 text-slate-400">{item.reason}</p>
                    </div>
                  ))}
                </div>
              </div>
            </div>
          )}
        </div>
      </div>

      {soarLogs.length > 0 && (
        <div className="rounded-xl border border-slate-800 bg-surface-900 p-5">
          <h3 className="text-xs font-semibold uppercase tracking-wider text-slate-400">
            Recent SOAR Audit Log
          </h3>
          <div className="mt-3 space-y-2 text-xs">
            {soarLogs.map((entry, idx) => (
              <div
                key={`${entry.timestamp}-${idx}`}
                className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-slate-800 bg-surface-950 px-3 py-2"
              >
                <div className="flex items-center gap-2">
                  <span className="rounded bg-slate-800 px-1.5 py-0.5 font-mono text-sky-300">
                    {entry.action}
                  </span>
                  <span className="font-mono text-slate-400">{entry.alert_id}</span>
                  <span className="text-slate-200">{entry.message}</span>
                </div>
                <span className="font-mono text-[11px] text-slate-500">
                  {entry.triggered_by} • {entry.status}
                </span>
              </div>
            ))}
          </div>
        </div>
      )}
    </section>
  );
}
