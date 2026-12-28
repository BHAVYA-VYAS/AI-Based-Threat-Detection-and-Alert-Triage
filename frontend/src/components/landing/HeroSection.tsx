"use client";

import Link from "next/link";
import { ArrowRight, CheckCircle2, Play, Search, Sparkles } from "lucide-react";

import type { BenchmarkMetricsResponse, OpsKPIs } from "@/lib/api";

interface HeroSectionProps {
  apiOnline: boolean | null;
  metrics: BenchmarkMetricsResponse | null;
  kpis: OpsKPIs | null;
}

export function HeroSection({ apiOnline, metrics, kpis }: HeroSectionProps) {
  const modelLabel =
    metrics?.benchmark_3stage?.model_used || "Gemini Flash";
  const stage1F1 = metrics?.test_metrics?.f1
    ? `${(metrics.test_metrics.f1 * 100).toFixed(2)}%`
    : "97.24%";
  const citationRate = metrics?.benchmark_3stage?.full_3_stage
    ? `${(metrics.benchmark_3stage.full_3_stage.citation_verification_rate * 100).toFixed(1)}%`
    : "96.4%";

  return (
    <section className="relative overflow-hidden bg-[#FAFAFA] pb-20 pt-16">
      {/* Subtle CSS dot-grid & soft radial glow */}
      <div
        aria-hidden="true"
        className="pointer-events-none absolute inset-0 opacity-50"
        style={{
          backgroundImage:
            "radial-gradient(rgba(24,24,27,0.09) 1px, transparent 1px)",
          backgroundSize: "24px 24px",
        }}
      />
      <div
        aria-hidden="true"
        className="pointer-events-none absolute -top-24 right-0 h-96 w-96 rounded-full bg-indigo-500/10 blur-3xl"
      />
      <div
        aria-hidden="true"
        className="pointer-events-none absolute bottom-0 left-10 h-72 w-72 rounded-full bg-rose-500/10 blur-3xl"
      />

      <div className="relative mx-auto grid max-w-6xl items-center gap-12 px-6 lg:grid-cols-12">
        {/* Left Column */}
        <div className="space-y-6 lg:col-span-6">
          <div className="inline-flex items-center gap-2 rounded-full border border-zinc-200 bg-white px-3 py-1 text-xs font-medium text-zinc-700 shadow-sm">
            <span
              className={`h-2 w-2 rounded-full ${
                apiOnline === true
                  ? "bg-emerald-500"
                  : apiOnline === false
                    ? "bg-zinc-400"
                    : "bg-amber-400"
              }`}
            />
            <span>
              {apiOnline ? "API Online" : "Self-Hosted Pipeline"} · XGBoost +{" "}
              {modelLabel} + Verifier
            </span>
          </div>

          <h1 className="text-4xl font-extrabold tracking-tight text-zinc-950 sm:text-5xl lg:leading-[1.08]">
            Evidence-Grounded AI SOC Triage Without Hallucinations.
          </h1>

          <p className="max-w-xl text-base leading-relaxed text-zinc-600">
            Filter noisy SIEM alerts with XGBoost, enrich IPs via AbuseIPDB, and
            programmatically verify every LLM citation before automated SOAR
            containment.
          </p>

          <div className="flex flex-wrap items-center gap-2.5">
            <Link
              href="/console"
              className="inline-flex items-center gap-1.5 whitespace-nowrap rounded-lg bg-zinc-950 px-4 py-2.5 text-xs font-semibold text-white shadow-sm transition hover:bg-zinc-800 sm:text-sm"
            >
              Open Live Console
              <ArrowRight className="h-4 w-4" />
            </Link>
            <a
              href="#free-check"
              className="inline-flex items-center gap-1.5 whitespace-nowrap rounded-lg border border-zinc-200 bg-white px-3.5 py-2.5 text-xs font-semibold text-zinc-800 shadow-sm transition hover:border-zinc-300 hover:bg-zinc-50 sm:text-sm"
            >
              <Search className="h-3.5 w-3.5 text-rose-600" />
              Try Free Check
            </a>
            <Link
              href="/console?demo=1"
              className="inline-flex items-center gap-1.5 whitespace-nowrap rounded-lg px-2.5 py-2.5 text-xs font-semibold text-indigo-600 transition hover:bg-indigo-50 sm:text-sm"
            >
              <Play className="h-3.5 w-3.5 fill-current" />
              Interactive Demo
            </Link>
          </div>

          <p className="text-xs font-medium text-zinc-500">
            Open-source · Self-hosted · SQLite + OCSF
          </p>
        </div>

        {/* Right Column: Layered Obsidian Preview Composition */}
        <div className="relative lg:col-span-6">
          <div className="rounded-2xl border border-zinc-800 bg-[#09090B] p-5 text-[#F4F4F5] shadow-2xl transition duration-200 hover:-translate-y-0.5">
            <div className="flex items-center justify-between border-b border-white/[0.08] pb-3 text-xs">
              <div className="flex items-center gap-2">
                <span className="h-2.5 w-2.5 rounded-full bg-rose-500" />
                <span className="font-mono font-semibold">SecAlertBench Console</span>
              </div>
              <span className="rounded-full border border-indigo-500/35 bg-indigo-500/15 px-2.5 py-0.5 font-mono text-[10px] text-indigo-200">
                {modelLabel}
              </span>
            </div>

            <div className="mt-4 grid grid-cols-3 gap-3">
              <div className="rounded-xl border border-white/[0.08] bg-[#0F0F12] p-3">
                <div className="text-[11px] text-[#71717A]">Stage 1 F1</div>
                <div className="mt-1 font-mono text-xl font-semibold tabular-nums text-indigo-300">
                  {stage1F1}
                </div>
              </div>
              <div className="rounded-xl border border-white/[0.08] bg-[#0F0F12] p-3">
                <div className="text-[11px] text-[#71717A]">Citation Verif</div>
                <div className="mt-1 font-mono text-xl font-semibold tabular-nums text-emerald-300">
                  {citationRate}
                </div>
              </div>
              <div className="rounded-xl border border-white/[0.08] bg-[#0F0F12] p-3">
                <div className="text-[11px] text-[#71717A]">Live Alerts</div>
                <div className="mt-1 font-mono text-xl font-semibold tabular-nums text-[#F4F4F5]">
                  {kpis?.total_live_alerts ?? 0}
                </div>
              </div>
            </div>

            <div className="mt-4 space-y-2 rounded-xl border border-white/[0.08] bg-[#0F0F12] p-3.5 text-xs">
              <div className="flex items-center justify-between gap-2">
                <span className="font-mono text-[#F4F4F5]">
                  T1190 · Apache Log4j2 JNDI Probe
                </span>
                <span className="rounded border border-rose-500/35 bg-rose-500/15 px-2 py-0.5 font-mono text-[10px] text-rose-300">
                  TRUE POSITIVE
                </span>
              </div>
              <div className="font-mono text-[11px] text-[#71717A]">
                sip=203.0.113.45 · uri=/ · P(Attack)=99.7%
              </div>
            </div>
          </div>

          {/* Offset Floating Mini-Card 1 */}
          <div className="mt-3 flex flex-wrap gap-3 sm:mt-0">
            <div className="inline-flex items-center gap-2 rounded-xl border border-emerald-500/30 bg-[#0F0F12] px-3.5 py-2 text-xs text-emerald-300 shadow-xl sm:absolute sm:-bottom-4 sm:-left-4">
              <CheckCircle2 className="h-4 w-4 text-emerald-400" />
              <span className="font-mono font-medium">3/3 Citations Verified</span>
            </div>

            {/* Offset Floating Mini-Card 2 */}
            <div className="inline-flex items-center gap-2 rounded-xl border border-white/[0.12] bg-[#0F0F12] px-3.5 py-2 text-xs text-[#F4F4F5] shadow-xl sm:absolute sm:-right-3 sm:-bottom-4">
              <Sparkles className="h-3.5 w-3.5 text-indigo-400" />
              <span className="font-mono text-[11px] text-[#A1A1AA]">
                RFC 5737 Demo · Dry Run
              </span>
            </div>
          </div>
        </div>
      </div>
    </section>
  );
}

