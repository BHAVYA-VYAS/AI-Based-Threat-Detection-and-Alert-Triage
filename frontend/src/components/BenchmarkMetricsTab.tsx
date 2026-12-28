"use client";

import {
  Bar,
  BarChart,
  CartesianGrid,
  Legend,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from "recharts";
import { BarChart3, CheckCircle2, Clock, ShieldAlert, Terminal } from "lucide-react";

import type { BenchmarkMetricsResponse } from "@/lib/api";

interface BenchmarkMetricsTabProps {
  metrics: BenchmarkMetricsResponse | null;
  loading: boolean;
}

export function BenchmarkMetricsTab({ metrics, loading }: BenchmarkMetricsTabProps) {
  const tm = metrics?.available ? metrics.test_metrics : undefined;
  const b3 = metrics?.benchmark_3stage ?? null;

  const comparisonData = b3
    ? [
        {
          metric: "Precision vs Sel. Acc",
          Stage1: Number((b3.stage1_only.precision * 100).toFixed(1)),
          Pipeline3Stage: Number((b3.full_3_stage.selective_accuracy * 100).toFixed(1)),
        },
        {
          metric: "Recall vs Citation Verif",
          Stage1: Number((b3.stage1_only.recall * 100).toFixed(1)),
          Pipeline3Stage: Number(
            (b3.full_3_stage.citation_verification_rate * 100).toFixed(1)
          ),
        },
        {
          metric: "F1 vs Selective F1",
          Stage1: Number((b3.stage1_only.f1 * 100).toFixed(1)),
          Pipeline3Stage: Number((b3.full_3_stage.selective_f1 * 100).toFixed(1)),
        },
      ]
    : [];

  return (
    <section className="space-y-8">
      {/* Stage 1 XGBoost Test Metrics */}
      <div className="space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div>
            <h2 className="text-base font-semibold text-[#F4F4F5]">
              Stage 1 XGBoost Pre-Filter Evaluation
            </h2>
            <p className="text-xs text-[#A1A1AA]">
              Held-out 15% test split from{" "}
              <code className="font-mono text-[#F4F4F5]">backend/app/ml/metrics.json</code>
              {metrics?.total_records ? ` (${metrics.total_records.toLocaleString()} records)` : ""}
            </p>
          </div>
          {loading && <span className="text-xs text-[#71717A]">Loading metrics...</span>}
        </div>

        {loading ? (
          <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
            {Array.from({ length: 4 }).map((_, i) => (
              <div
                key={i}
                className="h-24 animate-pulse rounded-xl border border-white/[0.08] bg-[#0F0F12]"
              />
            ))}
          </div>
        ) : (
          <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
            <div className="rounded-xl border border-white/[0.08] bg-[#0F0F12] p-4">
              <div className="text-[11px] font-medium uppercase tracking-wider text-[#71717A]">
                Test Precision
              </div>
              <div className="mt-2 font-mono text-2xl font-semibold tabular-nums text-[#F4F4F5]">
                {tm ? `${(tm.precision * 100).toFixed(2)}%` : "—"}
              </div>
              <div className="mt-1 text-[11px] text-[#A1A1AA]">
                True Positives / Predicted Positives
              </div>
            </div>

            <div className="rounded-xl border border-white/[0.08] bg-[#0F0F12] p-4">
              <div className="text-[11px] font-medium uppercase tracking-wider text-[#71717A]">
                Test Recall
              </div>
              <div className="mt-2 font-mono text-2xl font-semibold tabular-nums text-emerald-300">
                {tm ? `${(tm.recall * 100).toFixed(2)}%` : "—"}
              </div>
              <div className="mt-1 text-[11px] text-[#A1A1AA]">
                Attack detection sensitivity
              </div>
            </div>

            <div className="rounded-xl border border-white/[0.08] bg-[#0F0F12] p-4">
              <div className="text-[11px] font-medium uppercase tracking-wider text-[#71717A]">
                Test F1 Score
              </div>
              <div className="mt-2 font-mono text-2xl font-semibold tabular-nums text-indigo-300">
                {tm ? `${(tm.f1 * 100).toFixed(2)}%` : "—"}
              </div>
              <div className="mt-1 text-[11px] text-[#A1A1AA]">
                {metrics?.validation_f1
                  ? `Val F1: ${(metrics.validation_f1 * 100).toFixed(2)}%`
                  : "Harmonic mean"}
              </div>
            </div>

            <div className="rounded-xl border border-white/[0.08] bg-[#0F0F12] p-4">
              <div className="text-[11px] font-medium uppercase tracking-wider text-[#71717A]">
                ROC-AUC / FPR
              </div>
              <div className="mt-2 font-mono text-2xl font-semibold tabular-nums text-[#F4F4F5]">
                {tm ? tm.roc_auc.toFixed(4) : "—"}
              </div>
              <div className="mt-1 text-[11px] text-[#A1A1AA]">
                {tm
                  ? `FPR: ${(tm.false_positive_rate * 100).toFixed(2)}%`
                  : "Area under ROC curve"}
              </div>
            </div>
          </div>
        )}

        {tm && metrics?.split && metrics?.class_distribution ? (
          <div className="grid gap-4 md:grid-cols-2">
            <div className="rounded-xl border border-white/[0.08] bg-[#0F0F12] p-5">
              <h3 className="text-xs font-semibold uppercase tracking-wider text-[#A1A1AA]">
                Test Confusion Matrix (n={metrics.split.test})
              </h3>
              <div className="mt-3.5 grid grid-cols-2 gap-2.5 text-center font-mono text-xs">
                <div className="rounded-lg border border-emerald-500/20 bg-[#0B0B0D] p-3.5">
                  <div className="text-[11px] text-[#71717A]">True Negative (TN)</div>
                  <div className="mt-1 text-xl font-semibold tabular-nums text-emerald-300">
                    {tm.confusion_matrix.tn}
                  </div>
                </div>
                <div className="rounded-lg border border-amber-500/20 bg-[#0B0B0D] p-3.5">
                  <div className="text-[11px] text-[#71717A]">False Positive (FP)</div>
                  <div className="mt-1 text-xl font-semibold tabular-nums text-amber-300">
                    {tm.confusion_matrix.fp}
                  </div>
                </div>
                <div className="rounded-lg border border-rose-500/20 bg-[#0B0B0D] p-3.5">
                  <div className="text-[11px] text-[#71717A]">False Negative (FN)</div>
                  <div className="mt-1 text-xl font-semibold tabular-nums text-rose-300">
                    {tm.confusion_matrix.fn}
                  </div>
                </div>
                <div className="rounded-lg border border-indigo-500/20 bg-[#0B0B0D] p-3.5">
                  <div className="text-[11px] text-[#71717A]">True Positive (TP)</div>
                  <div className="mt-1 text-xl font-semibold tabular-nums text-indigo-300">
                    {tm.confusion_matrix.tp}
                  </div>
                </div>
              </div>
            </div>

            <div className="rounded-xl border border-white/[0.08] bg-[#0F0F12] p-5">
              <h3 className="text-xs font-semibold uppercase tracking-wider text-[#A1A1AA]">
                Dataset &amp; Split Summary
              </h3>
              <dl className="mt-3.5 divide-y divide-white/[0.06] text-xs">
                <div className="flex justify-between py-2">
                  <dt className="text-[#A1A1AA]">Total Records</dt>
                  <dd className="font-mono tabular-nums text-[#F4F4F5]">
                    {metrics.total_records}
                  </dd>
                </div>
                <div className="flex justify-between py-2">
                  <dt className="text-[#A1A1AA]">Attack (True Positive)</dt>
                  <dd className="font-mono tabular-nums text-rose-300">
                    {metrics.class_distribution.true_positive_attack}
                  </dd>
                </div>
                <div className="flex justify-between py-2">
                  <dt className="text-[#A1A1AA]">Non-Attack (False Positive)</dt>
                  <dd className="font-mono tabular-nums text-emerald-300">
                    {metrics.class_distribution.false_positive_non_attack}
                  </dd>
                </div>
                <div className="flex justify-between py-2">
                  <dt className="text-[#A1A1AA]">Stratified 70 / 15 / 15</dt>
                  <dd className="font-mono tabular-nums text-[#F4F4F5]">
                    {metrics.split.train} / {metrics.split.val} / {metrics.split.test}
                  </dd>
                </div>
              </dl>
            </div>
          </div>
        ) : (
          !loading && (
            <div className="rounded-xl border border-white/[0.08] bg-[#0F0F12] p-5 text-xs text-[#A1A1AA]">
              {metrics?.detail ||
                "Run scripts/train_xgboost.py and start the backend to view Stage 1 test metrics."}
            </div>
          )
        )}
      </div>

      {/* End-to-End 3-Stage Pipeline Evaluation */}
      <div className="space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div>
            <h2 className="text-base font-semibold text-[#F4F4F5]">
              End-to-End 3-Stage Pipeline Evaluation
            </h2>
            <p className="text-xs text-[#A1A1AA]">
              Stage 1 XGBoost vs. Full 3-Stage (XGBoost → Gemini → Evidence Verifier &amp;
              Abstention Gate)
            </p>
          </div>
          {b3 && (
            <span className="rounded-md border border-white/[0.08] bg-[#0F0F12] px-2.5 py-1 font-mono text-[11px] text-[#A1A1AA]">
              n={b3.sample_size} • {b3.model_used}
            </span>
          )}
        </div>

        {!b3 ? (
          <div className="rounded-xl border border-white/[0.08] bg-[#0F0F12] p-5 text-xs text-[#A1A1AA]">
            <div className="flex items-center gap-2 font-medium text-[#F4F4F5]">
              <Terminal className="h-4 w-4 text-indigo-400" />
              <span>No 3-stage benchmark results generated yet</span>
            </div>
            <pre className="mt-3 overflow-x-auto rounded-lg border border-white/[0.08] bg-[#0B0B0D] p-3 font-mono text-xs text-indigo-300">
              python scripts/benchmark_pipeline.py --limit 30
            </pre>
          </div>
        ) : (
          <div className="space-y-4">
            <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-5">
              <div className="rounded-xl border border-white/[0.08] bg-[#0F0F12] p-4">
                <div className="flex items-center justify-between text-[11px] uppercase tracking-wider text-[#71717A]">
                  <span>Selective F1</span>
                  <BarChart3 className="h-3.5 w-3.5 text-indigo-400" />
                </div>
                <div className="mt-2 font-mono text-2xl font-semibold tabular-nums text-indigo-300">
                  {(b3.full_3_stage.selective_f1 * 100).toFixed(1)}%
                </div>
                <div className="mt-1 text-[11px] text-[#A1A1AA]">
                  {b3.full_3_stage.auto_triaged_count}/{b3.sample_size} auto-triaged
                </div>
              </div>

              <div className="rounded-xl border border-white/[0.08] bg-[#0F0F12] p-4">
                <div className="flex items-center justify-between text-[11px] uppercase tracking-wider text-[#71717A]">
                  <span>Citation Verif</span>
                  <CheckCircle2 className="h-3.5 w-3.5 text-emerald-400" />
                </div>
                <div className="mt-2 font-mono text-2xl font-semibold tabular-nums text-emerald-300">
                  {(b3.full_3_stage.citation_verification_rate * 100).toFixed(1)}%
                </div>
                <div className="mt-1 text-[11px] text-[#A1A1AA]">Grounded in payload</div>
              </div>

              <div className="rounded-xl border border-white/[0.08] bg-[#0F0F12] p-4">
                <div className="flex items-center justify-between text-[11px] uppercase tracking-wider text-[#71717A]">
                  <span>Hallucination</span>
                  <ShieldAlert className="h-3.5 w-3.5 text-rose-400" />
                </div>
                <div className="mt-2 font-mono text-2xl font-semibold tabular-nums text-rose-300">
                  {(b3.full_3_stage.hallucination_rate * 100).toFixed(1)}%
                </div>
                <div className="mt-1 text-[11px] text-[#A1A1AA]">Caught by Stage 3</div>
              </div>

              <div className="rounded-xl border border-white/[0.08] bg-[#0F0F12] p-4">
                <div className="text-[11px] uppercase tracking-wider text-[#71717A]">
                  Abstention Rate
                </div>
                <div className="mt-2 font-mono text-2xl font-semibold tabular-nums text-amber-300">
                  {(b3.full_3_stage.abstention_rate * 100).toFixed(1)}%
                </div>
                <div className="mt-1 text-[11px] text-[#A1A1AA]">Human escalation</div>
              </div>

              <div className="rounded-xl border border-white/[0.08] bg-[#0F0F12] p-4">
                <div className="flex items-center justify-between text-[11px] uppercase tracking-wider text-[#71717A]">
                  <span>Avg Latency</span>
                  <Clock className="h-3.5 w-3.5 text-[#71717A]" />
                </div>
                <div className="mt-2 font-mono text-2xl font-semibold tabular-nums text-[#F4F4F5]">
                  {b3.full_3_stage.avg_latency_ms.toFixed(0)} ms
                </div>
                <div className="mt-1 text-[11px] text-[#A1A1AA]">End-to-end per alert</div>
              </div>
            </div>

            <div className="grid gap-4 lg:grid-cols-12">
              <div className="rounded-xl border border-white/[0.08] bg-[#0F0F12] p-5 lg:col-span-7">
                <h3 className="text-xs font-semibold uppercase tracking-wider text-[#A1A1AA]">
                  Stage 1 Only vs. Full 3-Stage (%)
                </h3>
                <div className="mt-4 h-56 w-full">
                  <ResponsiveContainer width="100%" height="100%">
                    <BarChart data={comparisonData} barGap={8}>
                      <CartesianGrid stroke="rgba(255,255,255,0.06)" vertical={false} />
                      <XAxis
                        dataKey="metric"
                        tick={{ fill: "#A1A1AA", fontSize: 11 }}
                        axisLine={{ stroke: "rgba(255,255,255,0.08)" }}
                        tickLine={false}
                      />
                      <YAxis
                        domain={[0, 100]}
                        tick={{ fill: "#71717A", fontSize: 11 }}
                        axisLine={false}
                        tickLine={false}
                      />
                      <Tooltip
                        cursor={{ fill: "rgba(255,255,255,0.04)" }}
                        formatter={(value: unknown, name: unknown) => [
                          `${value}%`,
                          String(name),
                        ]}
                        contentStyle={{
                          backgroundColor: "#0F0F12",
                          border: "1px solid rgba(255,255,255,0.12)",
                          borderRadius: "8px",
                          fontSize: "12px",
                          color: "#F4F4F5",
                        }}
                      />
                      <Legend
                        verticalAlign="top"
                        align="right"
                        iconType="circle"
                        iconSize={8}
                        wrapperStyle={{ fontSize: "11px", paddingBottom: "8px", color: "#A1A1AA" }}
                      />
                      <Bar dataKey="Stage1" name="Stage 1 Only" fill="#52525B" radius={[4, 4, 0, 0]} />
                      <Bar
                        dataKey="Pipeline3Stage"
                        name="Full 3-Stage"
                        fill="#6366F1"
                        radius={[4, 4, 0, 0]}
                      />
                    </BarChart>
                  </ResponsiveContainer>
                </div>
              </div>

              <div className="rounded-xl border border-white/[0.08] bg-[#0F0F12] p-5 lg:col-span-5">
                <h3 className="text-xs font-semibold uppercase tracking-wider text-[#A1A1AA]">
                  Abstention Breakdown
                </h3>
                <dl className="mt-4 divide-y divide-white/[0.06] text-xs">
                  <div className="flex items-center justify-between py-3">
                    <dt className="text-[#A1A1AA]">Hallucination Detected</dt>
                    <dd className="rounded border border-rose-500/30 bg-rose-500/10 px-2 py-0.5 font-mono tabular-nums text-rose-300">
                      {b3.abstention_breakdown.hallucination}
                    </dd>
                  </div>
                  <div className="flex items-center justify-between py-3">
                    <dt className="text-[#A1A1AA]">Low Confidence (&lt; 0.75)</dt>
                    <dd className="rounded border border-amber-500/30 bg-amber-500/10 px-2 py-0.5 font-mono tabular-nums text-amber-300">
                      {b3.abstention_breakdown.low_confidence}
                    </dd>
                  </div>
                  <div className="flex items-center justify-between py-3">
                    <dt className="text-[#A1A1AA]">Stage 1 / Stage 2 Disagreement</dt>
                    <dd className="rounded border border-orange-500/30 bg-orange-500/10 px-2 py-0.5 font-mono tabular-nums text-orange-300">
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
