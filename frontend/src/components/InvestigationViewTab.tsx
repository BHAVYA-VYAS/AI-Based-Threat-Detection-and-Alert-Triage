"use client";

import type { AlertInput, TriageResponse, Verdict } from "@/lib/api";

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
  return (
    <section className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-4 rounded-xl border border-slate-800 bg-surface-900 p-5">
        <div>
          <div className="flex items-center gap-2 text-xs text-slate-400">
            <span className="font-mono text-sky-300">{alert.alert_id}</span>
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
    </section>
  );
}
