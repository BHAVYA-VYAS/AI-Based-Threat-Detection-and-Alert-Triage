"use client";

import type { BenchmarkMetricsResponse } from "@/lib/api";

interface BenchmarkMetricsTabProps {
  metrics: BenchmarkMetricsResponse | null;
  loading: boolean;
}

export function BenchmarkMetricsTab({ metrics, loading }: BenchmarkMetricsTabProps) {
  const tm = metrics?.available ? metrics.test_metrics : undefined;
  const b3 = metrics?.benchmark_3stage ?? null;

  const stage1Cards = [
    {
      label: "Test Precision",
      value: tm ? `${(tm.precision * 100).toFixed(2)}%` : "—",
      subtitle: "True Positives / Predicted Positives",
    },
    {
      label: "Test Recall",
      value: tm ? `${(tm.recall * 100).toFixed(2)}%` : "—",
      subtitle: "Stage 1 Attack detection rate",
    },
    {
      label: "Test F1 Score",
      value: tm ? `${(tm.f1 * 100).toFixed(2)}%` : "—",
      subtitle: metrics?.validation_f1
        ? `Val F1: ${(metrics.validation_f1 * 100).toFixed(2)}%`
        : "Harmonic mean of Precision & Recall",
    },
    {
      label: "ROC-AUC",
      value: tm ? tm.roc_auc.toFixed(4) : "—",
      subtitle: tm
        ? `False Positive Rate: ${(tm.false_positive_rate * 100).toFixed(2)}%`
        : "Area under ROC curve",
    },
  ];

  return (
    <section className="space-y-8">
      <div className="space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div>
            <h2 className="text-lg font-semibold text-slate-100">
              Stage 1 XGBoost Test Metrics
            </h2>
            <p className="text-sm text-slate-400">
              Held-out 15% test split from{" "}
              <code className="text-sky-300">backend/app/ml/metrics.json</code> (8,322 total
              records).
            </p>
          </div>
          {loading && <span className="text-xs text-slate-400">Loading metrics...</span>}
        </div>

        <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
          {stage1Cards.map((card) => (
            <div
              key={card.label}
              className="rounded-xl border border-slate-800 bg-surface-900 p-5"
            >
              <p className="text-xs font-medium uppercase tracking-wider text-slate-400">
                {card.label}
              </p>
              <p className="mt-2 text-3xl font-semibold text-slate-100">{card.value}</p>
              <p className="mt-2 text-xs text-slate-500">{card.subtitle}</p>
            </div>
          ))}
        </div>

        {tm && metrics?.split && metrics?.class_distribution ? (
          <div className="grid gap-4 md:grid-cols-2">
            <div className="rounded-xl border border-slate-800 bg-surface-900 p-5 text-sm">
              <h3 className="font-semibold text-slate-100">Test Confusion Matrix</h3>
              <div className="mt-3 grid grid-cols-2 gap-3 text-center font-mono text-xs">
                <div className="rounded-lg border border-slate-800 bg-surface-950 p-3">
                  <div className="text-slate-400">True Negative (TN)</div>
                  <div className="mt-1 text-xl font-semibold text-emerald-300">
                    {tm.confusion_matrix.tn}
                  </div>
                </div>
                <div className="rounded-lg border border-slate-800 bg-surface-950 p-3">
                  <div className="text-slate-400">False Positive (FP)</div>
                  <div className="mt-1 text-xl font-semibold text-amber-300">
                    {tm.confusion_matrix.fp}
                  </div>
                </div>
                <div className="rounded-lg border border-slate-800 bg-surface-950 p-3">
                  <div className="text-slate-400">False Negative (FN)</div>
                  <div className="mt-1 text-xl font-semibold text-red-300">
                    {tm.confusion_matrix.fn}
                  </div>
                </div>
                <div className="rounded-lg border border-slate-800 bg-surface-950 p-3">
                  <div className="text-slate-400">True Positive (TP)</div>
                  <div className="mt-1 text-xl font-semibold text-sky-300">
                    {tm.confusion_matrix.tp}
                  </div>
                </div>
              </div>
            </div>

            <div className="rounded-xl border border-slate-800 bg-surface-900 p-5 text-sm text-slate-300">
              <h3 className="font-semibold text-slate-100">Dataset &amp; Split Summary</h3>
              <dl className="mt-3 space-y-2 text-xs">
                <div className="flex justify-between">
                  <dt className="text-slate-400">Total Records</dt>
                  <dd className="font-mono text-slate-100">{metrics.total_records}</dd>
                </div>
                <div className="flex justify-between">
                  <dt className="text-slate-400">Attack (True Positive)</dt>
                  <dd className="font-mono text-slate-100">
                    {metrics.class_distribution.true_positive_attack}
                  </dd>
                </div>
                <div className="flex justify-between">
                  <dt className="text-slate-400">Non-Attack (False Positive)</dt>
                  <dd className="font-mono text-slate-100">
                    {metrics.class_distribution.false_positive_non_attack}
                  </dd>
                </div>
                <div className="flex justify-between">
                  <dt className="text-slate-400">Train / Val / Test (70/15/15)</dt>
                  <dd className="font-mono text-slate-100">
                    {metrics.split.train} / {metrics.split.val} / {metrics.split.test}
                  </dd>
                </div>
              </dl>
            </div>
          </div>
        ) : (
          <div className="rounded-xl border border-slate-800 bg-surface-900 p-5 text-sm text-slate-400">
            {metrics?.detail ||
              "Run scripts/train_xgboost.py and start the backend to view Stage 1 test metrics."}
          </div>
        )}
      </div>

      {/* 3-Stage Pipeline Evaluation */}
      <div className="space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div>
            <h2 className="text-lg font-semibold text-slate-100">
              3-Stage Pipeline Evaluation
            </h2>
            <p className="text-sm text-slate-400">
              Stage 1 XGBoost vs. Full 3-Stage (XGBoost → Gemini → Verifier &amp; Abstention
              Gate) from <code className="text-sky-300">benchmark_results.json</code>.
            </p>
          </div>
          {b3 && (
            <span className="rounded-md border border-slate-700 bg-surface-900 px-3 py-1 font-mono text-xs text-slate-300">
              n={b3.sample_size} • {b3.model_used}
            </span>
          )}
        </div>

        {!b3 ? (
          <div className="rounded-xl border border-slate-800 bg-surface-900 p-5 text-sm text-slate-300">
            <p className="text-slate-400">
              No 3-stage benchmark results found yet. Generate{" "}
              <code className="text-sky-300">backend/app/ml/benchmark_results.json</code> by
              running:
            </p>
            <pre className="mt-3 overflow-x-auto rounded-lg border border-slate-800 bg-surface-950 p-3 font-mono text-xs text-sky-300">
              python scripts/benchmark_pipeline.py --limit 30
            </pre>
          </div>
        ) : (
          <div className="space-y-4">
            <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-5">
              <div className="rounded-xl border border-slate-800 bg-surface-900 p-4">
                <p className="text-xs uppercase tracking-wider text-slate-400">Selective F1</p>
                <p className="mt-2 text-2xl font-semibold text-sky-300">
                  {(b3.full_3_stage.selective_f1 * 100).toFixed(2)}%
                </p>
                <p className="mt-1 text-xs text-slate-500">
                  Acc: {(b3.full_3_stage.selective_accuracy * 100).toFixed(1)}% (
                  {b3.full_3_stage.auto_triaged_count}/{b3.sample_size} auto)
                </p>
              </div>
              <div className="rounded-xl border border-slate-800 bg-surface-900 p-4">
                <p className="text-xs uppercase tracking-wider text-slate-400">
                  Citation Verification
                </p>
                <p className="mt-2 text-2xl font-semibold text-emerald-300">
                  {(b3.full_3_stage.citation_verification_rate * 100).toFixed(1)}%
                </p>
                <p className="mt-1 text-xs text-slate-500">Grounded in raw payload</p>
              </div>
              <div className="rounded-xl border border-slate-800 bg-surface-900 p-4">
                <p className="text-xs uppercase tracking-wider text-slate-400">
                  Hallucination Rate
                </p>
                <p className="mt-2 text-2xl font-semibold text-red-300">
                  {(b3.full_3_stage.hallucination_rate * 100).toFixed(1)}%
                </p>
                <p className="mt-1 text-xs text-slate-500">Alerts with ungrounded citation</p>
              </div>
              <div className="rounded-xl border border-slate-800 bg-surface-900 p-4">
                <p className="text-xs uppercase tracking-wider text-slate-400">
                  Abstention Rate
                </p>
                <p className="mt-2 text-2xl font-semibold text-amber-300">
                  {(b3.full_3_stage.abstention_rate * 100).toFixed(1)}%
                </p>
                <p className="mt-1 text-xs text-slate-500">Escalated to human analyst</p>
              </div>
              <div className="rounded-xl border border-slate-800 bg-surface-900 p-4">
                <p className="text-xs uppercase tracking-wider text-slate-400">Avg Latency</p>
                <p className="mt-2 text-2xl font-semibold text-slate-100">
                  {b3.full_3_stage.avg_latency_ms.toFixed(0)} ms
                </p>
                <p className="mt-1 text-xs text-slate-500">End-to-end per alert</p>
              </div>
            </div>

            <div className="grid gap-4 md:grid-cols-2">
              <div className="rounded-xl border border-slate-800 bg-surface-900 p-5 text-sm">
                <h3 className="font-semibold text-slate-100">
                  Stage 1 Only vs. Full 3-Stage (Same {b3.sample_size}-Alert Sample)
                </h3>
                <table className="mt-3 w-full text-left text-xs">
                  <thead className="border-b border-slate-800 text-slate-400">
                    <tr>
                      <th className="py-2">Pipeline</th>
                      <th className="py-2">Precision / Acc</th>
                      <th className="py-2">Recall / Verif</th>
                      <th className="py-2">F1</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-800/70 font-mono">
                    <tr>
                      <td className="py-2 font-sans text-slate-200">Stage 1 Only (XGBoost)</td>
                      <td className="py-2 text-slate-300">
                        {(b3.stage1_only.precision * 100).toFixed(1)}%
                      </td>
                      <td className="py-2 text-slate-300">
                        {(b3.stage1_only.recall * 100).toFixed(1)}%
                      </td>
                      <td className="py-2 text-slate-100">
                        {(b3.stage1_only.f1 * 100).toFixed(1)}%
                      </td>
                    </tr>
                    <tr>
                      <td className="py-2 font-sans text-sky-300">
                        Full 3-Stage (Selective)
                      </td>
                      <td className="py-2 text-slate-300">
                        {(b3.full_3_stage.selective_accuracy * 100).toFixed(1)}%
                      </td>
                      <td className="py-2 text-emerald-300">
                        {(b3.full_3_stage.citation_verification_rate * 100).toFixed(1)}%
                      </td>
                      <td className="py-2 text-sky-300">
                        {(b3.full_3_stage.selective_f1 * 100).toFixed(1)}%
                      </td>
                    </tr>
                  </tbody>
                </table>
              </div>

              <div className="rounded-xl border border-slate-800 bg-surface-900 p-5 text-sm">
                <h3 className="font-semibold text-slate-100">Abstention Breakdown</h3>
                <dl className="mt-3 space-y-2 text-xs">
                  <div className="flex justify-between">
                    <dt className="text-slate-400">Hallucination Detected</dt>
                    <dd className="font-mono text-red-300">
                      {b3.abstention_breakdown.hallucination}
                    </dd>
                  </div>
                  <div className="flex justify-between">
                    <dt className="text-slate-400">Low Confidence (&lt; 0.75)</dt>
                    <dd className="font-mono text-amber-300">
                      {b3.abstention_breakdown.low_confidence}
                    </dd>
                  </div>
                  <div className="flex justify-between">
                    <dt className="text-slate-400">Stage 1 / Stage 2 Disagreement</dt>
                    <dd className="font-mono text-orange-300">
                      {b3.abstention_breakdown.stage_disagreement}
                    </dd>
                  </div>
                </dl>
              </div>
            </div>
          </div>
        )}
      </div>
    </section>
  );
}
