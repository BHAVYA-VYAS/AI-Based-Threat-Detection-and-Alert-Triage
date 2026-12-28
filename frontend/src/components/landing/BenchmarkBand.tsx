"use client";

import Link from "next/link";
import { ArrowRight } from "lucide-react";

import type { BenchmarkMetricsResponse } from "@/lib/api";

interface BenchmarkBandProps {
  metrics: BenchmarkMetricsResponse | null;
}

export function BenchmarkBand({ metrics }: BenchmarkBandProps) {
  const isLive = Boolean(metrics?.available && metrics?.test_metrics);
  const tm = metrics?.test_metrics;
  const b3 = metrics?.benchmark_3stage;

  const testF1 = tm ? `${(tm.f1 * 100).toFixed(2)}%` : "97.24%";
  const rocAuc = tm ? tm.roc_auc.toFixed(4) : "0.9988";
  const selectiveF1 = b3
    ? `${(b3.full_3_stage.selective_f1 * 100).toFixed(1)}%`
    : "100.0%";
  const citationVerif = b3
    ? `${(b3.full_3_stage.citation_verification_rate * 100).toFixed(1)}%`
    : "96.4%";
  const abstentionRate = b3
    ? `${(b3.full_3_stage.abstention_rate * 100).toFixed(1)}%`
    : "26.7%";
  const totalRecords = metrics?.total_records
    ? metrics.total_records.toLocaleString()
    : "8,322";

  const s1HeldOutPct = tm ? Number((tm.f1 * 100).toFixed(2)) : 97.24;
  const s3SelectivePct = b3
    ? Number((b3.full_3_stage.selective_f1 * 100).toFixed(1))
    : 100.0;
  const verifPct = b3
    ? Number((b3.full_3_stage.citation_verification_rate * 100).toFixed(1))
    : 96.4;
  const hallucinationsCaught = b3?.abstention_breakdown?.hallucination ?? 2;

  const cards = [
    { label: "Stage 1 Test F1", value: testF1, accent: "text-indigo-300" },
    { label: "ROC-AUC", value: rocAuc, accent: "text-[#F4F4F5]" },
    { label: "Selective F1", value: selectiveF1, accent: "text-indigo-300" },
    { label: "Citation Verif", value: citationVerif, accent: "text-emerald-300" },
    { label: "Abstention Gate", value: abstentionRate, accent: "text-amber-300" },
    { label: "Dataset Records", value: totalRecords, accent: "text-[#F4F4F5]" },
  ];

  return (
    <section
      id="benchmarks"
      className="border-y border-white/10 bg-[#09090B] py-16 text-[#F4F4F5]"
    >
      <div className="mx-auto max-w-6xl px-6">
        <div className="flex flex-wrap items-end justify-between gap-4">
          <div>
            <div className="flex items-center gap-2">
              <span className="text-xs font-semibold uppercase tracking-wider text-indigo-400">
                Held-Out Evaluation
              </span>
              {!isLive && (
                <span className="rounded border border-white/10 bg-[#0F0F12] px-2 py-0.5 font-mono text-[10px] text-[#A1A1AA]">
                  Snapshot
                </span>
              )}
            </div>
            <h2 className="mt-1.5 text-2xl font-bold tracking-tight text-white sm:text-3xl">
              Reproducible SecAlertBench Metrics
            </h2>
          </div>

          <Link
            href="/console"
            className="inline-flex items-center gap-1.5 rounded-lg border border-white/15 bg-[#0F0F12] px-4 py-2 text-xs font-semibold text-[#F4F4F5] transition hover:bg-[#141418]"
          >
            View Full Benchmarks
            <ArrowRight className="h-3.5 w-3.5" />
          </Link>
        </div>

        <div className="mt-8 grid gap-3 sm:grid-cols-2 lg:grid-cols-6">
          {cards.map((c) => (
            <div
              key={c.label}
              className="rounded-xl border border-white/[0.08] bg-[#0F0F12] p-4"
            >
              <div className="text-[11px] uppercase tracking-wider text-[#71717A]">
                {c.label}
              </div>
              <div
                className={`mt-2 font-mono text-2xl font-semibold tabular-nums ${c.accent}`}
              >
                {c.value}
              </div>
            </div>
          ))}
        </div>

        {/* Compact Stage 1 vs. 3-Stage Comparison Bar */}
        <div className="mt-6 rounded-xl border border-white/[0.08] bg-[#0F0F12] p-5">
          <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
            <span className="font-semibold text-[#F4F4F5]">
              Stage 1 Held-Out Test F1 vs. 3-Stage Selective F1 &amp; Grounding
            </span>
            <span className="font-mono text-[#A1A1AA]">
              {b3?.model_used || "Gemini Flash"} · {hallucinationsCaught} hallucinations
              caught (n={b3?.sample_size ?? 30})
            </span>
          </div>
          <div className="mt-4 space-y-3 font-mono text-xs">
            <div className="space-y-1">
              <div className="flex justify-between text-[#A1A1AA]">
                <span>Stage 1 XGBoost Test F1 (n={metrics?.split?.test ?? 1249})</span>
                <span>{s1HeldOutPct}%</span>
              </div>
              <div className="h-2 w-full overflow-hidden rounded-full bg-white/[0.06]">
                <div
                  className="h-full rounded-full bg-zinc-500"
                  style={{ width: `${s1HeldOutPct}%` }}
                />
              </div>
            </div>
            <div className="space-y-1">
              <div className="flex justify-between text-indigo-300">
                <span>
                  Full 3-Stage Selective F1 ({b3?.full_3_stage.auto_triaged_count ?? 22}/
                  {b3?.sample_size ?? 30} auto-triaged)
                </span>
                <span>{s3SelectivePct}%</span>
              </div>
              <div className="h-2 w-full overflow-hidden rounded-full bg-white/[0.06]">
                <div
                  className="h-full rounded-full bg-indigo-500"
                  style={{ width: `${s3SelectivePct}%` }}
                />
              </div>
            </div>
            <div className="space-y-1">
              <div className="flex justify-between text-emerald-300">
                <span>Stage 3 Citation Verification Rate</span>
                <span>{verifPct}%</span>
              </div>
              <div className="h-2 w-full overflow-hidden rounded-full bg-white/[0.06]">
                <div
                  className="h-full rounded-full bg-emerald-500"
                  style={{ width: `${verifPct}%` }}
                />
              </div>
            </div>
          </div>
        </div>
      </div>
    </section>
  );
}

