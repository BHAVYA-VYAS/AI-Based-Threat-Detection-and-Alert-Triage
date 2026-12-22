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
  needs_review: "bg-amber-500/15 text-amber-300 border-amber-500/40",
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
          {loading ? "Running /api/triage..." : "Run Triage"}
        </button>
      </div>

      {error && (
        <div className="rounded-xl border border-red-500/40 bg-red-500/10 p-4 text-sm text-red-200">
          {error}
        </div>
      )}

      <div className="grid gap-6 lg:grid-cols-2">
        <div className="rounded-xl border border-slate-800 bg-surface-900 p-5">
          <h3 className="text-sm font-semibold uppercase tracking-wider text-slate-400">
            Raw Alert Payload
          </h3>
          <pre className="mt-3 overflow-x-auto rounded-lg border border-slate-800 bg-surface-950 p-4 font-mono text-xs text-slate-300">
            {JSON.stringify(alert.raw_payload, null, 2)}
          </pre>
        </div>

        <div className="space-y-4 rounded-xl border border-slate-800 bg-surface-900 p-5">
          <h3 className="text-sm font-semibold uppercase tracking-wider text-slate-400">
            Evidence-Grounded Triage Result
          </h3>

          {!triageResult ? (
            <p className="text-sm text-slate-400">
              Click <span className="font-medium text-slate-200">Run Triage</span> to query{" "}
              <code className="rounded bg-surface-950 px-1.5 py-0.5 text-xs text-sky-300">
                POST /api/triage
              </code>
              .
            </p>
          ) : (
            <div className="space-y-4">
              <div className="flex flex-wrap items-center gap-3">
                <span
                  className={`rounded-full border px-3 py-1 text-xs font-semibold uppercase ${VERDICT_STYLES[triageResult.verdict]}`}
                >
                  {triageResult.verdict.replace("_", " ")}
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
                    ? "Stage 3 Verification Passed"
                    : "Verification Failed (Abstain)"}
                </span>
              </div>

              <p className="text-sm leading-relaxed text-slate-200">
                {triageResult.explanation}
              </p>

              <div className="space-y-2">
                <h4 className="text-xs font-semibold uppercase tracking-wider text-slate-400">
                  Cited Evidence ({triageResult.cited_evidence.length})
                </h4>
                <div className="space-y-2">
                  {triageResult.cited_evidence.map((item, idx) => (
                    <div
                      key={`${item.field_path}-${idx}`}
                      className="rounded-lg border border-slate-800 bg-surface-950 p-3 text-xs"
                    >
                      <div className="flex items-center justify-between gap-2">
                        <span className="font-mono text-sky-300">{item.field_path}</span>
                        <span className="truncate font-mono text-slate-300">
                          {item.quoted_value}
                        </span>
                      </div>
                      <p className="mt-1 text-slate-400">{item.rationale}</p>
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

