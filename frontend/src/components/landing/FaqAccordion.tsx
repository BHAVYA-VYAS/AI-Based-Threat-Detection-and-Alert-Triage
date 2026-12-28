"use client";

import { useState } from "react";
import { ChevronDown } from "lucide-react";

const FAQS = [
  {
    q: "How does SecAlertBench prevent LLM hallucinations?",
    a: "Stage 3 runs a deterministic programmatic verifier that checks every cited field and quoted substring against the raw alert payload. If any citation is fabricated or confidence falls below 0.75, the gate abstains and routes the alert to human_escalation.",
  },
  {
    q: "Does the Free IP & Payload Check write to data/soc.db or trigger Discord?",
    a: "No. POST /api/free-check runs strictly read-only enrichment and Stage 1 scoring without inserting alerts into SQLite or firing SOAR webhooks.",
  },
  {
    q: "Can I run the console without paid API keys?",
    a: "Yes. If GEMINI_API_KEY or ABUSEIPDB_API_KEY are unset, the pipeline gracefully falls back to Stage 1 XGBoost + deterministic local intel, and SOAR supports a persisted dry_run mode.",
  },
  {
    q: "How is DEMO data separated from real LIVE honeypot captures?",
    a: "Demo runner alerts are tagged with is_demo = 1 in SQLite and render a distinct DEMO badge. Clicking Clear Demo Data removes only is_demo = 1 rows, leaving real honeypot alerts and policies intact.",
  },
  {
    q: "Is it safe to expose the honeypot sensor?",
    a: "The honeypot sensor (scripts/honeypot.Dockerfile) runs as a non-root user with zero backend code or API keys, serves only static decoys, and forwards sanitized payloads over X-API-Key. Keep ports 3000 and 8000 private.",
  },
];

export function FaqAccordion() {
  const [openIdx, setOpenIdx] = useState<number | null>(0);

  return (
    <section className="bg-white py-16">
      <div className="mx-auto max-w-3xl px-6">
        <h2 className="text-center text-2xl font-bold tracking-tight text-zinc-950">
          Frequently Asked Questions
        </h2>

        <div className="mt-8 divide-y divide-zinc-200 rounded-2xl border border-zinc-200 bg-white">
          {FAQS.map((item, idx) => {
            const isOpen = openIdx === idx;
            return (
              <div key={item.q}>
                <button
                  type="button"
                  onClick={() => setOpenIdx(isOpen ? null : idx)}
                  className="flex w-full items-center justify-between gap-4 px-5 py-4 text-left text-sm font-semibold text-zinc-950 hover:bg-zinc-50"
                >
                  <span>{item.q}</span>
                  <ChevronDown
                    className={`h-4 w-4 shrink-0 text-zinc-500 transition-transform ${
                      isOpen ? "rotate-180" : ""
                    }`}
                  />
                </button>
                {isOpen && (
                  <div className="px-5 pb-4 text-xs leading-relaxed text-zinc-600">
                    {item.a}
                  </div>
                )}
              </div>
            );
          })}
        </div>
      </div>
    </section>
  );
}

