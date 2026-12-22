"use client";

interface MetricCard {
  label: string;
  value: string;
  subtitle: string;
}

const PLACEHOLDER_METRICS: MetricCard[] = [
  {
    label: "Stage 1 Pre-Filter Recall",
    value: "—",
    subtitle: "Target: ≥ 99% malicious recall (XGBoost)",
  },
  {
    label: "End-to-End F1 Score",
    value: "—",
    subtitle: "Evaluated on local SecAlertBench split",
  },
  {
    label: "Citation Grounding Rate",
    value: "—",
    subtitle: "Stage 3 programmatic verification pass %",
  },
  {
    label: "Abstention Rate",
    value: "—",
    subtitle: "Alerts routed to human review",
  },
];

export function BenchmarkMetricsTab() {
  return (
    <section className="space-y-6">
      <div>
        <h2 className="text-lg font-semibold text-slate-100">
          SecAlertBench Benchmark Metrics
        </h2>
        <p className="text-sm text-slate-400">
          Placeholder dashboard for tracking Stage 1–3 accuracy, latency, and grounding
          metrics from <code className="text-sky-300">scripts/benchmark_pipeline.py</code>.
        </p>
      </div>

      <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
        {PLACEHOLDER_METRICS.map((metric) => (
          <div
            key={metric.label}
            className="rounded-xl border border-slate-800 bg-surface-900 p-5"
          >
            <p className="text-xs font-medium uppercase tracking-wider text-slate-400">
              {metric.label}
            </p>
            <p className="mt-2 text-3xl font-semibold text-slate-100">{metric.value}</p>
            <p className="mt-2 text-xs text-slate-500">{metric.subtitle}</p>
          </div>
        ))}
      </div>

      <div className="rounded-xl border border-slate-800 bg-surface-900 p-5 text-sm text-slate-300">
        <h3 className="font-semibold text-slate-100">Next Steps for Benchmarking</h3>
        <ul className="mt-2 list-disc space-y-1 pl-5 text-slate-400">
          <li>
            Clone SecAlertBench into <code className="text-sky-300">data/SecAlertBench/</code>{" "}
            (ignored by Git).
          </li>
          <li>
            Implement Stage 1 (<code className="text-sky-300">backend/app/ml/</code>), Stage 2 (
            <code className="text-sky-300">backend/app/llm/</code>), and Stage 3 (
            <code className="text-sky-300">backend/app/verifier/</code>).
          </li>
          <li>
            Run <code className="text-sky-300">python3 scripts/benchmark_pipeline.py</code> and
            expose summary JSON via the backend API.
          </li>
        </ul>
      </div>
    </section>
  );
}

