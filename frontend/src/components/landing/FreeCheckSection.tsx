"use client";

import { useState } from "react";
import { Loader2, Search, ShieldAlert, ShieldCheck } from "lucide-react";

import { runFreeCheck, type FreeCheckResult } from "@/lib/api";

const SAMPLE_CHIPS: {
  label: string;
  ip: string;
  payload: string;
}[] = [
  {
    label: "Public IP (204.215.41.40)",
    ip: "204.215.41.40",
    payload: "",
  },
  {
    label: "SQLi Probe",
    ip: "198.51.100.77",
    payload: "/api/login?user=admin' UNION SELECT null,null--",
  },
  {
    label: "Log4j JNDI",
    ip: "203.0.113.45",
    payload: "${jndi:ldap://example.invalid/a}",
  },
  {
    label: "Benign /health",
    ip: "127.0.0.1",
    payload: "/health",
  },
];

export function FreeCheckSection() {
  const [ip, setIp] = useState("");
  const [payload, setPayload] = useState("");
  const [busy, setBusy] = useState(false);
  const [offlineNote, setOfflineNote] = useState<string | null>(null);
  const [result, setResult] = useState<FreeCheckResult | null>(null);

  async function executeCheck(targetIp: string, targetPayload: string) {
    if (!targetIp.trim() && !targetPayload.trim()) return;
    setBusy(true);
    setOfflineNote(null);
    try {
      const res = await runFreeCheck({
        ip: targetIp.trim() || undefined,
        payload_or_url: targetPayload.trim() || undefined,
      });
      setResult(res);
    } catch {
      setResult(null);
      setOfflineNote(
        "Backend API is currently offline. Start FastAPI on port 8000 to run live AbuseIPDB & XGBoost checks."
      );
    } finally {
      setBusy(false);
    }
  }

  function handleSubmit(e: React.FormEvent) {
    e.preventDefault();
    void executeCheck(ip, payload);
  }

  function handleChipClick(chip: (typeof SAMPLE_CHIPS)[number]) {
    setIp(chip.ip);
    setPayload(chip.payload);
    void executeCheck(chip.ip, chip.payload);
  }

  return (
    <section id="free-check" className="bg-white py-16">
      <div className="mx-auto max-w-4xl px-6">
        <div className="text-center">
          <span className="inline-flex items-center rounded-full border border-rose-200 bg-rose-50 px-3 py-0.5 text-xs font-semibold text-rose-700">
            Zero-Pollution Sandbox
          </span>
          <h2 className="mt-3 text-2xl font-bold tracking-tight text-zinc-950 sm:text-3xl">
            Free IP Reputation &amp; Payload Check
          </h2>
          <p className="mt-2 text-sm text-zinc-600">
            Test an IP address or HTTP payload against AbuseIPDB, Stage 1 XGBoost, and
            deterministic MITRE ATT&amp;CK rules without writing to{" "}
            <code className="rounded bg-zinc-100 px-1.5 py-0.5 font-mono text-xs text-zinc-800">
              soc.db
            </code>{" "}
            or firing Discord webhooks.
          </p>
        </div>

        <form
          onSubmit={handleSubmit}
          className="mt-8 rounded-2xl border border-zinc-200 bg-zinc-50/70 p-5 shadow-sm"
        >
          <div className="grid gap-3 md:grid-cols-12">
            <input
              type="text"
              value={ip}
              onChange={(e) => setIp(e.target.value)}
              placeholder="IP Address (e.g., 204.215.41.40)"
              className="rounded-lg border border-zinc-200 bg-white px-3.5 py-2.5 font-mono text-xs text-zinc-900 placeholder:text-zinc-400 focus:border-rose-500 focus:outline-none focus:ring-2 focus:ring-rose-500/15 md:col-span-4"
            />
            <input
              type="text"
              value={payload}
              onChange={(e) => setPayload(e.target.value)}
              placeholder="URL or payload (e.g., /api?id=1 UNION SELECT 1,2)"
              className="rounded-lg border border-zinc-200 bg-white px-3.5 py-2.5 font-mono text-xs text-zinc-900 placeholder:text-zinc-400 focus:border-rose-500 focus:outline-none focus:ring-2 focus:ring-rose-500/15 md:col-span-6"
            />
            <button
              type="submit"
              disabled={busy}
              className="inline-flex items-center justify-center gap-1.5 rounded-lg bg-rose-600 px-4 py-2.5 text-xs font-semibold text-white shadow-sm transition hover:bg-rose-700 disabled:opacity-50 md:col-span-2"
            >
              {busy ? (
                <Loader2 className="h-3.5 w-3.5 animate-spin" />
              ) : (
                <Search className="h-3.5 w-3.5" />
              )}
              Analyze
            </button>
          </div>

          {/* 4 Sample Chips */}
          <div className="mt-3.5 flex flex-wrap items-center gap-2">
            <span className="text-[11px] font-medium text-zinc-500">Samples:</span>
            {SAMPLE_CHIPS.map((chip) => (
              <button
                key={chip.label}
                type="button"
                onClick={() => handleChipClick(chip)}
                className="rounded-full border border-zinc-200 bg-white px-3 py-1 font-mono text-[11px] text-zinc-700 transition hover:border-rose-300 hover:bg-rose-50 hover:text-rose-700"
              >
                {chip.label}
              </button>
            ))}
          </div>
        </form>

        {offlineNote && (
          <div className="mt-4 rounded-xl border border-amber-200 bg-amber-50 px-4 py-3 text-xs text-amber-800">
            {offlineNote}
          </div>
        )}

        {result && (
          <div className="mt-4 grid gap-4 rounded-2xl border border-zinc-200 bg-white p-5 text-xs shadow-sm sm:grid-cols-3">
            <div className="space-y-1.5">
              <div className="font-semibold uppercase tracking-wider text-zinc-400">
                Verdict &amp; Rule Match
              </div>
              <div className="flex flex-wrap items-center gap-2">
                <span
                  className={`inline-flex items-center gap-1 rounded-full px-2.5 py-0.5 font-mono text-[10px] font-semibold uppercase ${
                    result.risk_level === "high"
                      ? "bg-rose-100 text-rose-700"
                      : result.risk_level === "medium"
                        ? "bg-amber-100 text-amber-700"
                        : "bg-emerald-100 text-emerald-700"
                  }`}
                >
                  {result.risk_level === "high" ? (
                    <ShieldAlert className="h-3 w-3" />
                  ) : (
                    <ShieldCheck className="h-3 w-3" />
                  )}
                  {result.risk_level} risk
                </span>
                <span className="font-semibold text-zinc-900">
                  {result.probe_match.rule_name}
                </span>
              </div>
            </div>

            <div className="space-y-1.5">
              <div className="font-semibold uppercase tracking-wider text-zinc-400">
                IP Reputation
              </div>
              <p className="text-zinc-700">
                {result.ip_intel?.summary || "No IP address supplied."}
              </p>
            </div>

            <div className="space-y-2">
              <div className="font-semibold uppercase tracking-wider text-zinc-400">
                Stage 1 &amp; MITRE ATT&amp;CK
              </div>
              {result.stage1_score !== null && (
                <div className="space-y-1">
                  <div className="flex justify-between font-mono text-[11px] text-zinc-700">
                    <span>XGBoost P(Attack)</span>
                    <span>{(result.stage1_score * 100).toFixed(1)}%</span>
                  </div>
                  <div className="h-1.5 w-full overflow-hidden rounded-full bg-zinc-100">
                    <div
                      className="h-full rounded-full bg-indigo-600"
                      style={{ width: `${Math.round(result.stage1_score * 100)}%` }}
                    />
                  </div>
                </div>
              )}
              <div className="flex flex-wrap gap-1.5">
                {result.mitre_techniques.map((m) => (
                  <span
                    key={m.technique_id}
                    className="rounded border border-zinc-200 bg-zinc-50 px-2 py-0.5 font-mono text-[10px] text-zinc-700"
                  >
                    {m.technique_id}
                  </span>
                ))}
              </div>
            </div>
          </div>
        )}
      </div>
    </section>
  );
}

