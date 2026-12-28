"use client";

import { useState } from "react";
import { Brain, CheckCircle2, Clock, FileCode2, FileJson } from "lucide-react";

const SNIPPETS: Record<"nginx" | "modsec" | "sigma", string> = {
  nginx: `location = /api/login {\n  deny 203.0.113.45;\n  return 403;\n}`,
  modsec: `SecRule REMOTE_ADDR "@ipMatch 203.0.113.45" \\\n  "id:990001,phase:1,deny,status:403"`,
  sigma: `title: SQL Injection Probe\ndetection:\n  selection:\n    c-ip: "203.0.113.45"`,
};

export function BentoFeatures() {
  const [ruleTab, setRuleTab] = useState<"nginx" | "modsec" | "sigma">("nginx");

  return (
    <section id="features" className="bg-white py-16">
      <div className="mx-auto max-w-6xl px-6">
        <div className="max-w-2xl">
          <h2 className="text-2xl font-bold tracking-tight text-zinc-950 sm:text-3xl">
            Engineered for Determinism, Auditability, and Speed.
          </h2>
          <p className="mt-2 text-sm text-zinc-600">
            Every verdict, citation, latency span, and defense rule is verifiable and
            persisted locally.
          </p>
        </div>

        <div className="mt-8 grid gap-4 lg:grid-cols-3">
          {/* 1. Wide Tile: Evidence-Grounded Citations */}
          <div className="rounded-2xl border border-zinc-200 bg-zinc-50/60 p-6 lg:col-span-2">
            <div className="flex items-center gap-2 text-xs font-semibold text-emerald-700">
              <CheckCircle2 className="h-4 w-4" />
              Evidence-Grounded Citations
            </div>
            <h3 className="mt-2 text-base font-bold text-zinc-950">
              Zero Unverified LLM Claims in Production
            </h3>
            <p className="mt-1 text-xs leading-relaxed text-zinc-600">
              Stage 3 programmatically checks every quoted field and substring against raw
              alert telemetry, abstaining to <code className="font-mono">human_escalation</code>{" "}
              if any citation fails.
            </p>
            <div className="mt-4 grid gap-2 rounded-xl border border-zinc-200 bg-white p-3 font-mono text-[11px] sm:grid-cols-2">
              <div className="rounded-lg border border-emerald-200 bg-emerald-50/70 p-2.5 text-emerald-900">
                ✓ uri: &quot;/api/login&quot;
              </div>
              <div className="rounded-lg border border-emerald-200 bg-emerald-50/70 p-2.5 text-emerald-900">
                ✓ parameter: &quot;user=admin&apos; OR 1=1--&quot;
              </div>
            </div>
          </div>

          {/* 2. Compact Tile: Per-Stage Latency Trace */}
          <div className="rounded-2xl border border-zinc-200 bg-zinc-50/60 p-6">
            <div className="flex items-center gap-2 text-xs font-semibold text-indigo-700">
              <Clock className="h-4 w-4" />
              Per-Stage Latency Trace
            </div>
            <h3 className="mt-2 text-base font-bold text-zinc-950">
              Millisecond Pipeline Observability
            </h3>
            <div className="mt-4 space-y-2 font-mono text-[11px] text-zinc-700">
              <div className="flex justify-between">
                <span>XGBoost</span>
                <span>4.2 ms</span>
              </div>
              <div className="h-1.5 rounded-full bg-zinc-200">
                <div className="h-full w-1/6 rounded-full bg-indigo-600" />
              </div>
              <div className="flex justify-between">
                <span>AbuseIPDB</span>
                <span>18.5 ms</span>
              </div>
              <div className="h-1.5 rounded-full bg-zinc-200">
                <div className="h-full w-1/3 rounded-full bg-emerald-500" />
              </div>
              <div className="flex justify-between">
                <span>Verifier</span>
                <span>0.4 ms</span>
              </div>
            </div>
          </div>

          {/* 3. Compact Tile: Deterministic Defense Rules */}
          <div className="rounded-2xl border border-zinc-200 bg-zinc-50/60 p-6">
            <div className="flex items-center justify-between gap-2">
              <span className="flex items-center gap-1.5 text-xs font-semibold text-rose-700">
                <FileCode2 className="h-4 w-4" />
                Defense Rules
              </span>
              <div className="inline-flex rounded-md border border-zinc-200 bg-white p-0.5 text-[10px]">
                {(["nginx", "modsec", "sigma"] as const).map((t) => (
                  <button
                    key={t}
                    type="button"
                    onClick={() => setRuleTab(t)}
                    className={`rounded px-2 py-0.5 font-medium uppercase ${
                      ruleTab === t ? "bg-zinc-900 text-white" : "text-zinc-500"
                    }`}
                  >
                    {t}
                  </button>
                ))}
              </div>
            </div>
            <pre className="mt-3 overflow-x-auto rounded-lg border border-zinc-200 bg-white p-3 font-mono text-[10px] text-zinc-800">
              {SNIPPETS[ruleTab]}
            </pre>
          </div>

          {/* 4. Compact Tile: OCSF & Forensic Export */}
          <div className="rounded-2xl border border-zinc-200 bg-zinc-50/60 p-6">
            <div className="flex items-center gap-2 text-xs font-semibold text-zinc-800">
              <FileJson className="h-4 w-4 text-indigo-600" />
              OCSF &amp; Forensic Export
            </div>
            <pre className="mt-3 overflow-x-auto rounded-lg border border-zinc-200 bg-white p-3 font-mono text-[10px] text-zinc-700">
              {`{\n  "class_uid": 2004,\n  "class_name": "Detection Finding",\n  "severity_id": 5\n}`}
            </pre>
          </div>

          {/* 5. Wide Tile: Analyst Context Memory */}
          <div className="rounded-2xl border border-zinc-200 bg-zinc-50/60 p-6 lg:col-span-1">
            <div className="flex items-center gap-2 text-xs font-semibold text-indigo-700">
              <Brain className="h-4 w-4" />
              Analyst Context Memory
            </div>
            <h3 className="mt-2 text-base font-bold text-zinc-950">
              Persistent Rules &amp; Guardrails
            </h3>
            <div className="mt-3 space-y-2 text-[11px]">
              <div className="flex items-center justify-between rounded-lg border border-zinc-200 bg-white px-3 py-2">
                <span className="truncate text-zinc-800">
                  Ignore internal scanner 10.0.0.5
                </span>
                <span className="rounded bg-emerald-100 px-1.5 py-0.5 font-mono text-[10px] text-emerald-700">
                  ACTIVE
                </span>
              </div>
              <div className="flex gap-2 font-mono text-[10px]">
                <span className="rounded border border-zinc-200 bg-white px-2 py-1 text-zinc-700">
                  SOAR: dry_run
                </span>
                <span className="rounded border border-amber-200 bg-amber-50 px-2 py-1 text-amber-800">
                  Block IP: Approval
                </span>
              </div>
            </div>
          </div>
        </div>
      </div>
    </section>
  );
}

