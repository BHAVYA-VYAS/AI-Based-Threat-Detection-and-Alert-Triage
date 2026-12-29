"use client";

import { useState } from "react";
import {
  AlertTriangle,
  ArrowRight,
  CheckCircle2,
  Copy,
  FileText,
  Lock,
  MailWarning,
  Send,
  ShieldAlert,
  Sparkles,
  Trash2,
} from "lucide-react";
import { toast } from "sonner";

import {
  escalatePhishingAlert,
  type AlertInput,
  type PhishingEscalateResponse,
  type Severity,
} from "@/lib/api";
import {
  analysePhishingEmail,
  buildAiHandoffPrompt,
  buildIncidentNote,
  SAMPLE_PHISHING_EMAIL,
  type AuthStatus,
  type PhishingAnalysisResult,
  type PhishingSeverity,
} from "@/lib/phishingParser";
import { cn } from "@/lib/utils";

interface PhishingAnalyserTabProps {
  onEscalatedAlertOpen: (alert: AlertInput) => void;
  onAlertCreated: () => void;
}

const SEV_STYLES: Record<PhishingSeverity, string> = {
  CRITICAL: "border-rose-500/40 bg-rose-500/15 text-rose-300",
  HIGH: "border-amber-500/40 bg-amber-500/15 text-amber-300",
  MEDIUM: "border-yellow-500/30 bg-yellow-500/10 text-yellow-200",
  LOW: "border-emerald-500/35 bg-emerald-500/10 text-emerald-300",
};

const AUTH_STYLES: Record<AuthStatus, string> = {
  pass: "border-emerald-500/35 bg-emerald-500/10 text-emerald-300",
  fail: "border-rose-500/40 bg-rose-500/15 text-rose-300",
  softfail: "border-amber-500/40 bg-amber-500/15 text-amber-300",
  neutral: "border-zinc-700 bg-[#09090b] text-zinc-300",
  none: "border-zinc-700 bg-[#09090b] text-zinc-400",
  unknown: "border-zinc-800 bg-[#09090b] text-zinc-500",
};

export function PhishingAnalyserTab({
  onEscalatedAlertOpen,
  onAlertCreated,
}: PhishingAnalyserTabProps) {
  const [rawEmail, setRawEmail] = useState("");
  const [result, setResult] = useState<PhishingAnalysisResult | null>(null);
  const [includeHeaders, setIncludeHeaders] = useState(false);
  const [escalating, setEscalating] = useState(false);
  const [escalated, setEscalated] = useState<PhishingEscalateResponse | null>(null);

  function handleAnalyse() {
    if (!rawEmail.trim()) {
      toast.error("Paste raw email headers or body text first.");
      return;
    }
    // 100% client-side execution: zero network requests.
    const parsed = analysePhishingEmail(rawEmail);
    setResult(parsed);
    setEscalated(null);
  }

  function handleLoadExample() {
    setRawEmail(SAMPLE_PHISHING_EMAIL);
    setResult(null);
    setEscalated(null);
  }

  function handleClear() {
    setRawEmail("");
    setResult(null);
    setEscalated(null);
  }

  function copyText(label: string, text: string) {
    void navigator.clipboard?.writeText(text);
    toast.success(`Copied ${label}`);
  }

  async function handleEscalate() {
    if (!result || escalating) return;
    setEscalating(true);
    try {
      const mappedSeverity: Severity = result.severity.toLowerCase() as Severity;
      const res = await escalatePhishingAlert({
        subject: result.subject.slice(0, 240),
        verdict: result.verdict,
        severity: mappedSeverity,
        score: result.score,
        source_ip: result.primaryPublicIp,
        from_email: result.from?.email || null,
        reply_to_email: result.replyTo?.email || null,
        spf: result.auth.spf,
        dkim: result.auth.dkim,
        dmarc: result.auth.dmarc,
        defanged_urls: result.urls.map((u) => u.defanged),
        findings: result.findings.map(
          (f) => `[${f.severity}] ${f.category}: ${f.evidence}`
        ),
        mitre_techniques: result.mitreTechniques,
        sanitized_header_snippet: includeHeaders
          ? result.sanitizedHeaderSnippet
          : null,
      });
      setEscalated(res);
      onAlertCreated();
      toast.success(`Escalated as ${res.alert.alert_id}`);
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "Escalation failed");
    } finally {
      setEscalating(false);
    }
  }

  return (
    <section className="space-y-4 pt-1">
      {/* Privacy Header Strip */}
      <div className="flex shrink-0 flex-wrap items-center justify-between gap-2 rounded-[3px] border border-zinc-800 bg-[#0f1115] px-4 py-2.5">
        <div className="flex items-center gap-2">
          <MailWarning className="h-4 w-4 text-indigo-400" />
          <h2 className="text-xs font-semibold uppercase tracking-wider text-zinc-100">
            Phishing Analyser
          </h2>
          <span className="inline-flex items-center gap-1 rounded-[2px] border border-emerald-500/35 bg-emerald-500/10 px-2 py-0.5 font-mono text-[10px] text-emerald-300">
            <Lock className="h-2.5 w-2.5" />
            Browser-only • No data uploaded until you escalate
          </span>
        </div>
        <span className="font-mono text-[10px] text-zinc-500">
          URLs defanged • Zero HTML rendering • Zero SSRF
        </span>
      </div>

      {/* 2-Column Split Layout */}
      <div className="grid gap-4 lg:grid-cols-12">
        {/* Left Pane: Input */}
        <div className="flex flex-col rounded-[3px] border border-zinc-800 bg-[#0f1115] p-4 lg:col-span-5">
          <div className="flex items-center justify-between gap-2">
            <label
              htmlFor="phish-raw-input"
              className="font-mono text-[10px] uppercase tracking-wider text-zinc-400"
            >
              Raw Email (Headers, Body, or Both)
            </label>
            <div className="flex items-center gap-2">
              <button
                type="button"
                onClick={handleLoadExample}
                className="font-mono text-[11px] text-indigo-300 hover:text-indigo-200"
              >
                Try with example →
              </button>
              <button
                type="button"
                onClick={handleClear}
                className="inline-flex items-center gap-1 rounded-[2px] border border-zinc-800 bg-[#09090b] px-2 py-0.5 font-mono text-[10px] text-zinc-400 hover:text-zinc-200"
              >
                <Trash2 className="h-2.5 w-2.5" />
                Clear
              </button>
            </div>
          </div>

          <textarea
            id="phish-raw-input"
            value={rawEmail}
            onChange={(e) => setRawEmail(e.target.value)}
            rows={18}
            placeholder="Paste raw email source (.eml headers + body) or suspicious message text here..."
            className="mt-2.5 w-full flex-1 rounded-[2px] border border-zinc-800 bg-[#09090b] p-3 font-mono text-[11px] leading-relaxed text-zinc-200 placeholder:text-zinc-600 focus:border-indigo-500/60 focus:outline-none"
          />

          <div className="mt-3 flex items-center justify-between gap-2">
            <span className="font-mono text-[10px] text-zinc-500">
              {rawEmail.length.toLocaleString()} chars · local regex/heuristic parser
            </span>
            <button
              type="button"
              onClick={handleAnalyse}
              className="inline-flex h-8 items-center gap-1.5 rounded-[2px] bg-[#F4F4F5] px-3.5 text-xs font-semibold text-[#09090B] hover:bg-white"
            >
              <ShieldAlert className="h-3.5 w-3.5" />
              Analyse Email
            </button>
          </div>
        </div>

        {/* Right Pane: Verdict & Evidence */}
        <div className="space-y-4 lg:col-span-7">
          {!result ? (
            <div className="flex h-full min-h-[420px] flex-col items-center justify-center rounded-[3px] border border-dashed border-zinc-800 bg-[#0f1115] p-8 text-center">
              <MailWarning className="h-7 w-7 text-zinc-600" />
              <p className="mt-3 text-xs font-medium text-zinc-200">
                Paste an email on the left and click <span className="font-mono">Analyse Email</span>
              </p>
              <p className="mt-1 max-w-md font-mono text-[11px] text-zinc-500">
                Extracts SPF/DKIM/DMARC, Reply-To spoofing, Received IP hops, defanged URLs,
                and social-engineering cues locally in your browser.
              </p>
            </div>
          ) : (
            <>
              {/* 1. Verdict / Severity / Score / MITRE Strip */}
              <div className="rounded-[3px] border border-zinc-800 bg-[#0f1115] p-4">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="flex flex-wrap items-center gap-2">
                    <span
                      className={cn(
                        "rounded-[2px] border px-2 py-0.5 font-mono text-xs font-semibold uppercase",
                        SEV_STYLES[result.severity]
                      )}
                    >
                      {result.verdict}
                    </span>
                    <span
                      className={cn(
                        "rounded-[2px] border px-2 py-0.5 font-mono text-[11px] uppercase",
                        SEV_STYLES[result.severity]
                      )}
                    >
                      {result.severity}
                    </span>
                    <span className="rounded-[2px] border border-zinc-800 bg-[#09090b] px-2 py-0.5 font-mono text-[11px] tabular-nums text-zinc-200">
                      Score {result.score}/100
                    </span>
                  </div>

                  <div className="flex flex-wrap gap-1">
                    {result.mitreTechniques.map((m) => (
                      <span
                        key={m.technique_id}
                        className="rounded-[2px] border border-indigo-500/30 bg-indigo-500/10 px-1.5 py-0.5 font-mono text-[10px] text-indigo-200"
                      >
                        {m.technique_id} · {m.technique_name}
                      </span>
                    ))}
                  </div>
                </div>
                <div className="mt-2.5 truncate font-mono text-xs text-zinc-200" title={result.subject}>
                  Subject: {result.subject}
                </div>
              </div>

              {/* 2. Auth & Spoofing Checks */}
              <div className="rounded-[3px] border border-zinc-800 bg-[#0f1115] p-4">
                <h3 className="font-mono text-[10px] font-semibold uppercase tracking-wider text-zinc-400">
                  Authentication &amp; Header Alignment
                </h3>
                <div className="mt-2.5 flex flex-wrap gap-2 font-mono text-[11px]">
                  {(["spf", "dkim", "dmarc"] as const).map((k) => (
                    <span
                      key={k}
                      className={cn(
                        "rounded-[2px] border px-2 py-0.5 uppercase",
                        AUTH_STYLES[result.auth[k]]
                      )}
                    >
                      {k}: {result.auth[k]}
                    </span>
                  ))}
                </div>
                <dl className="mt-3 grid gap-2 rounded-[2px] border border-zinc-800/80 bg-[#09090b] p-2.5 font-mono text-[11px]">
                  <div className="flex flex-wrap justify-between gap-2">
                    <dt className="text-zinc-500">From</dt>
                    <dd className="break-all text-zinc-200">{result.from?.raw || "—"}</dd>
                  </div>
                  <div className="flex flex-wrap justify-between gap-2">
                    <dt className="text-zinc-500">Reply-To</dt>
                    <dd className="break-all text-zinc-200">{result.replyTo?.raw || "—"}</dd>
                  </div>
                  <div className="flex flex-wrap justify-between gap-2">
                    <dt className="text-zinc-500">Return-Path</dt>
                    <dd className="break-all text-zinc-200">{result.returnPath?.raw || "—"}</dd>
                  </div>
                </dl>
              </div>

              {/* 3. Defanged URLs & 4. Received IP Hops */}
              <div className="grid gap-4 md:grid-cols-2">
                <div className="rounded-[3px] border border-zinc-800 bg-[#0f1115] p-4">
                  <h3 className="font-mono text-[10px] font-semibold uppercase tracking-wider text-zinc-400">
                    Defanged URLs ({result.urls.length})
                  </h3>
                  {result.urls.length === 0 ? (
                    <p className="mt-2 font-mono text-[11px] text-zinc-500">No URLs extracted.</p>
                  ) : (
                    <ul className="mt-2 space-y-2">
                      {result.urls.map((u, i) => (
                        <li
                          key={i}
                          className="rounded-[2px] border border-zinc-800 bg-[#09090b] p-2 font-mono text-[11px]"
                        >
                          <div className="break-all text-zinc-200">{u.defanged}</div>
                          {u.flags.length > 0 && (
                            <div className="mt-1 flex flex-wrap gap-1">
                              {u.flags.map((f) => (
                                <span
                                  key={f}
                                  className="rounded-[2px] border border-amber-500/35 bg-amber-500/10 px-1.5 py-0.5 text-[9px] text-amber-300"
                                >
                                  {f}
                                </span>
                              ))}
                            </div>
                          )}
                        </li>
                      ))}
                    </ul>
                  )}
                </div>

                <div className="rounded-[3px] border border-zinc-800 bg-[#0f1115] p-4">
                  <h3 className="font-mono text-[10px] font-semibold uppercase tracking-wider text-zinc-400">
                    Received IP Hops ({result.ipHops.length})
                  </h3>
                  {result.ipHops.length === 0 ? (
                    <p className="mt-2 font-mono text-[11px] text-zinc-500">
                      No Received header IPs found.
                    </p>
                  ) : (
                    <ul className="mt-2 space-y-1.5">
                      {result.ipHops.map((h) => (
                        <li
                          key={h.ip}
                          className="flex items-center justify-between gap-2 rounded-[2px] border border-zinc-800 bg-[#09090b] px-2.5 py-1.5 font-mono text-[11px] tabular-nums"
                        >
                          <div>
                            <div className="text-zinc-200">{h.ip}</div>
                            <div className="text-[10px] text-zinc-500">{h.note}</div>
                          </div>
                          <span
                            className={cn(
                              "rounded-[2px] border px-1.5 py-0.5 text-[9px] uppercase",
                              h.classification === "public"
                                ? "border-rose-500/35 bg-rose-500/10 text-rose-300"
                                : "border-zinc-700 bg-[#0f1115] text-zinc-400"
                            )}
                          >
                            {h.classification === "public" ? "Public" : "Private/Reserved"}
                          </span>
                        </li>
                      ))}
                    </ul>
                  )}
                </div>
              </div>

              {/* 5. Signals, FP Checks & Next Steps */}
              <div className="rounded-[3px] border border-zinc-800 bg-[#0f1115] p-4">
                <h3 className="font-mono text-[10px] font-semibold uppercase tracking-wider text-zinc-400">
                  Detected Signals ({result.findings.length})
                </h3>
                {result.findings.length === 0 ? (
                  <p className="mt-2 font-mono text-[11px] text-zinc-500">
                    No high-risk heuristic signals triggered.
                  </p>
                ) : (
                  <ul className="mt-2 space-y-1.5">
                    {result.findings.map((f, idx) => (
                      <li
                        key={idx}
                        className="flex items-start justify-between gap-2 rounded-[2px] border border-zinc-800 bg-[#09090b] px-2.5 py-1.5 text-xs"
                      >
                        <div>
                          <span className="font-mono text-[11px] font-semibold text-zinc-200">
                            {f.category}:
                          </span>{" "}
                          <span className="font-mono text-[11px] text-indigo-300">
                            {f.evidence}
                          </span>
                          <p className="mt-0.5 text-[11px] text-zinc-400">{f.detail}</p>
                        </div>
                        <span
                          className={cn(
                            "shrink-0 rounded-[2px] border px-1.5 py-0.5 font-mono text-[9px] uppercase",
                            SEV_STYLES[f.severity]
                          )}
                        >
                          {f.severity}
                        </span>
                      </li>
                    ))}
                  </ul>
                )}

                <div className="mt-3 grid gap-3 border-t border-zinc-800 pt-3 md:grid-cols-2">
                  <div>
                    <div className="font-mono text-[10px] uppercase text-zinc-500">
                      False-Positive Checks
                    </div>
                    <ul className="mt-1 space-y-1 text-[11px] text-zinc-400">
                      {result.falsePositiveChecks.map((fp, i) => (
                        <li key={i}>• {fp}</li>
                      ))}
                    </ul>
                  </div>
                  <div>
                    <div className="font-mono text-[10px] uppercase text-zinc-500">
                      Recommended Actions
                    </div>
                    <ul className="mt-1 space-y-1 text-[11px] text-zinc-300">
                      {result.recommendedActions.map((act, i) => (
                        <li key={i}>• {act}</li>
                      ))}
                    </ul>
                  </div>
                </div>
              </div>

              {/* 6. Action Row & Explicit Backend Escalation */}
              <div className="rounded-[3px] border border-zinc-800 bg-[#0f1115] p-4">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="flex flex-wrap items-center gap-2">
                    <button
                      type="button"
                      onClick={() => copyText("AI Prompt", buildAiHandoffPrompt(result))}
                      className="inline-flex h-7 items-center gap-1.5 rounded-[2px] border border-zinc-700 bg-[#09090b] px-2.5 font-mono text-[11px] text-zinc-200 hover:border-zinc-500"
                    >
                      <Sparkles className="h-3 w-3 text-indigo-400" />
                      Copy AI Prompt
                    </button>
                    <button
                      type="button"
                      onClick={() => copyText("Incident Note", buildIncidentNote(result))}
                      className="inline-flex h-7 items-center gap-1.5 rounded-[2px] border border-zinc-700 bg-[#09090b] px-2.5 font-mono text-[11px] text-zinc-200 hover:border-zinc-500"
                    >
                      <FileText className="h-3 w-3 text-zinc-400" />
                      Copy Incident Note
                    </button>
                  </div>

                  <button
                    type="button"
                    disabled={escalating}
                    onClick={() => void handleEscalate()}
                    className="inline-flex h-8 items-center gap-1.5 rounded-[2px] border border-rose-500/40 bg-rose-500/15 px-3 font-mono text-xs font-medium text-rose-200 hover:bg-rose-500/25 disabled:opacity-50"
                  >
                    <Send className="h-3 w-3" />
                    {escalating ? "Escalating..." : "Escalate to SecAlertBench →"}
                  </button>
                </div>

                <div className="mt-2.5 flex flex-wrap items-center justify-between gap-2 border-t border-zinc-800/80 pt-2.5">
                  <label className="inline-flex cursor-pointer items-center gap-2 font-mono text-[10px] text-zinc-400">
                    <input
                      type="checkbox"
                      checked={includeHeaders}
                      onChange={(e) => setIncludeHeaders(e.target.checked)}
                      className="rounded border-zinc-700 bg-[#09090b]"
                    />
                    Include sanitized header snippet on escalation (optional)
                  </label>
                  <span className="font-mono text-[10px] text-zinc-500">
                    Sends: sanitized summary
                    {result.primaryPublicIp
                      ? ` + public IP ${result.primaryPublicIp} for AbuseIPDB`
                      : " (no public IP to enrich)"}
                  </span>
                </div>

                {escalated && (
                  <div className="mt-3 flex flex-wrap items-center justify-between gap-2 rounded-[2px] border border-emerald-500/35 bg-emerald-500/10 px-3 py-2 text-xs text-emerald-200">
                    <div className="flex items-center gap-2 font-mono text-[11px]">
                      <CheckCircle2 className="h-3.5 w-3.5 text-emerald-400" />
                      <span>
                        Saved as <strong>{escalated.alert.alert_id}</strong> (
                        {escalated.enrichment_status.replaceAll("_", " ")})
                      </span>
                    </div>
                    <button
                      type="button"
                      onClick={() => onEscalatedAlertOpen(escalated.alert)}
                      className="inline-flex items-center gap-1 rounded-[2px] border border-emerald-400/40 bg-[#09090b] px-2.5 py-1 font-mono text-[11px] text-emerald-200 hover:bg-emerald-500/20"
                    >
                      Open in Investigation
                      <ArrowRight className="h-3 w-3" />
                    </button>
                  </div>
                )}
              </div>
            </>
          )}
        </div>
      </div>
    </section>
  );
}

