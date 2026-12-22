"use client";

import type { BenchmarkMetricsResponse } from "@/lib/api";

interface BenchmarkMetricsTabProps {
  metrics: BenchmarkMetricsResponse | null;
  loading: boolean;
}

export function BenchmarkMetricsTab({ metrics, loading }: BenchmarkMetricsTabProps) {
  const tm = metrics?.available ? metrics.test_metrics : undefined;

  const cards = [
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
    <section className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div>
          <h2 className="text-lg font-semibold text-slate-100">
            SecAlertBench Benchmark Metrics
          </h2>
          <p className="text-sm text-slate-400">
            Stage 1 XGBoost evaluation from{" "}
            <code className="text-sky-300">GET /api/metrics</code> (
            <code className="text-sky-300">backend/app/ml/metrics.json</code>).
          </p>
        </div>
        {loading && (
          <span className="text-xs text-slate-400">Loading metrics...</span>
        )}
      </div>

      <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
        {cards.map((card) => (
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
              <div className="flex justify-between">
                <dt className="text-slate-400">Stage 2 &amp; 3 Grounding Metrics</dt>
                <dd className="text-amber-300">Pending Phase 2</dd>
              </div>
            </dl>
          </div>
        </div>
      ) : (
        <div className="rounded-xl border border-slate-800 bg-surface-900 p-5 text-sm text-slate-300">
          <p className="text-slate-400">
            {metrics?.detail ||
              "Run scripts/train_xgboost.py and start the backend to view Stage 1 test metrics."}
          </p>
        </div>
      )}
    </section>
  );
}
