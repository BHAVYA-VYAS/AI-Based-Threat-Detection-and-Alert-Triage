"use client";

import { useState } from "react";
import {
  ArrowRight,
  ChevronDown,
  ChevronRight,
  Clock,
  Download,
  Layers,
  ShieldAlert,
} from "lucide-react";

import type { AlertInput, CorrelatedIncident, Severity } from "@/lib/api";
import { downloadMarkdownFile, generateIncidentForensicMarkdown } from "@/lib/defenseRules";
import { cn, formatTimestamp } from "@/lib/utils";

interface IncidentsTabProps {
  incidents: CorrelatedIncident[];
  loading: boolean;
  onSelectAndInvestigate: (alert: AlertInput) => void;
}

const SEV_STYLE: Record<Severity, string> = {
  critical: "border-rose-500/35 bg-rose-500/10 text-rose-300",
  high: "border-orange-500/35 bg-orange-500/10 text-orange-300",
  medium: "border-amber-500/35 bg-amber-500/10 text-amber-300",
  low: "border-emerald-500/35 bg-emerald-500/10 text-emerald-300",
};

export function IncidentsTab({
  incidents,
  loading,
  onSelectAndInvestigate,
}: IncidentsTabProps) {
  const [expandedId, setExpandedId] = useState<string | null>(
    incidents[0]?.incident_id ?? null
  );
  const [graphVisible, setGraphVisible] = useState<Record<string, boolean>>({});

  return (
    <section className="space-y-5">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h2 className="text-base font-semibold text-[#F4F4F5]">
            Correlated Security Incidents
          </h2>
          <p className="text-xs text-[#A1A1AA]">
            Live alerts sharing the same source IP within a 60-minute window are
            automatically grouped into campaigns.
          </p>
        </div>
        <span className="rounded-md border border-white/[0.08] bg-[#0F0F12] px-3 py-1 font-mono text-xs text-[#A1A1AA]">
          {loading ? "Loading..." : `${incidents.length} correlated incident(s)`}
        </span>
      </div>

      {loading ? (
        <div className="space-y-3">
          {Array.from({ length: 3 }).map((_, i) => (
            <div
              key={i}
              className="h-24 animate-pulse rounded-xl border border-white/[0.08] bg-[#0F0F12]"
            />
          ))}
        </div>
      ) : incidents.length === 0 ? (
        <div className="flex flex-col items-center justify-center gap-2 rounded-xl border border-white/[0.08] bg-[#0F0F12] py-14 text-center">
          <Layers className="h-6 w-6 text-[#71717A]" />
          <p className="text-sm font-medium text-[#F4F4F5]">No correlated incidents yet</p>
          <p className="max-w-md text-xs text-[#71717A]">
            Send live traffic via <code className="font-mono text-[#A1A1AA]">POST /api/ingest</code>{" "}
            or <code className="font-mono text-[#A1A1AA]">scripts/live_honeypot_sensor.py</code> to
            see multi-alert attack campaigns correlated by source IP.
          </p>
        </div>
      ) : (
        <div className="space-y-3">
          {incidents.map((inc) => {
            const isExpanded = expandedId === inc.incident_id;
            return (
              <div
                key={inc.incident_id}
                className="overflow-hidden rounded-xl border border-white/[0.08] bg-[#0F0F12]"
              >
                <button
                  type="button"
                  onClick={() =>
                    setExpandedId((prev) =>
                      prev === inc.incident_id ? null : inc.incident_id
                    )
                  }
                  className="flex w-full flex-wrap items-center justify-between gap-4 p-4 text-left transition-colors duration-150 hover:bg-[#141418]"
                >
                  <div className="flex items-start gap-3">
                    {isExpanded ? (
                      <ChevronDown className="mt-0.5 h-4 w-4 text-[#71717A]" />
                    ) : (
                      <ChevronRight className="mt-0.5 h-4 w-4 text-[#71717A]" />
                    )}
                    <div className="space-y-1.5">
                      <div className="flex flex-wrap items-center gap-2">
                        <span className="font-mono text-xs font-semibold text-indigo-300">
                          {inc.incident_id}
                        </span>
                        {inc.is_demo && (
                          <span className="rounded-full border border-indigo-500/40 bg-indigo-500/15 px-2 py-0.5 text-[10px] font-semibold uppercase text-indigo-300">
                            DEMO
                          </span>
                        )}
                        <span
                          className={cn(
                            "rounded-full border px-2 py-0.5 text-[10px] font-semibold uppercase",
                            SEV_STYLE[inc.severity]
                          )}
                        >
                          {inc.severity}
                        </span>
                        <span className="rounded border border-white/[0.08] bg-[#0B0B0D] px-2 py-0.5 font-mono text-[11px] text-[#F4F4F5]">
                          sip: {inc.sip}
                        </span>
                        <span className="rounded border border-white/[0.08] bg-[#0B0B0D] px-2 py-0.5 font-mono text-[11px] uppercase text-[#A1A1AA]">
                          {inc.combined_verdict.replace(/_/g, " ")}
                        </span>
                      </div>

                      <div className="flex flex-wrap gap-1.5">
                        {inc.attack_stages.map((stage) => (
                          <span
                            key={stage}
                            className="rounded bg-white/[0.05] px-2 py-0.5 text-[11px] text-[#A1A1AA]"
                          >
                            {stage}
                          </span>
                        ))}
                      </div>
                    </div>
                  </div>

                  <div className="flex items-center gap-4 text-right text-xs">
                    <span
                      role="button"
                      tabIndex={0}
                      onClick={(e) => {
                        e.stopPropagation();
                        downloadMarkdownFile(
                          `${inc.incident_id}-forensic-report.md`,
                          generateIncidentForensicMarkdown(inc)
                        );
                      }}
                      onKeyDown={(e) => {
                        if (e.key === "Enter") {
                          e.stopPropagation();
                          downloadMarkdownFile(
                            `${inc.incident_id}-forensic-report.md`,
                            generateIncidentForensicMarkdown(inc)
                          );
                        }
                      }}
                      className="inline-flex items-center gap-1 rounded-lg border border-white/[0.1] bg-[#0B0B0D] px-2.5 py-1 text-[11px] font-medium text-[#F4F4F5] hover:border-indigo-500/40"
                    >
                      <Download className="h-3 w-3" />
                      Export .md
                    </span>
                    <div>
                      <div className="flex items-center justify-end gap-1 font-mono tabular-nums text-[#F4F4F5]">
                        <ShieldAlert className="h-3.5 w-3.5 text-rose-400" />
                        {inc.alert_count} alert{inc.alert_count === 1 ? "" : "s"}
                      </div>
                      <div className="mt-0.5 flex items-center gap-1 font-mono text-[11px] text-[#71717A]">
                        <Clock className="h-3 w-3" />
                        {formatTimestamp(inc.last_seen)}
                      </div>
                    </div>
                  </div>
                </button>

                {isExpanded && (
                  <div className="border-t border-white/[0.08] bg-[#0B0B0D]">
                    <div className="flex flex-wrap items-center justify-between gap-2 border-b border-white/[0.06] px-6 py-2.5 text-[11px]">
                      <div className="flex flex-wrap items-center gap-1.5">
                        {(inc.mitre_techniques || []).map((m) => (
                          <span
                            key={m.technique_id}
                            className="rounded border border-indigo-500/30 bg-indigo-500/10 px-2 py-0.5 font-mono text-[10px] text-indigo-200"
                          >
                            {m.technique_id} • {m.technique_name}
                          </span>
                        ))}
                      </div>
                      <button
                        type="button"
                        onClick={() =>
                          setGraphVisible((prev) => ({
                            ...prev,
                            [inc.incident_id]: !(prev[inc.incident_id] ?? true),
                          }))
                        }
                        className="rounded border border-white/[0.1] bg-[#0F0F12] px-2.5 py-1 font-mono text-[10px] text-[#A1A1AA] hover:text-[#F4F4F5]"
                      >
                        {(graphVisible[inc.incident_id] ?? true)
                          ? "Hide Attack Graph"
                          : "Show Attack Graph"}
                      </button>
                    </div>

                    {(graphVisible[inc.incident_id] ?? true) && (
                      <div className="overflow-x-auto border-b border-white/[0.06] px-6 py-4">
                        <div className="grid min-w-[640px] grid-cols-4 items-center gap-3 text-xs">
                          <div className="rounded-lg border border-rose-500/35 bg-rose-500/10 p-2.5">
                            <div className="font-mono text-[10px] uppercase text-rose-300">
                              Source Entity
                            </div>
                            <div className="mt-1 font-mono font-semibold text-[#F4F4F5]">
                              {inc.sip}
                            </div>
                          </div>

                          <div className="rounded-lg border border-white/[0.1] bg-[#0F0F12] p-2.5">
                            <div className="font-mono text-[10px] uppercase text-[#71717A]">
                              Targeted URIs / Rules
                            </div>
                            <div className="mt-1 truncate font-mono text-[11px] text-[#F4F4F5]">
                              {(inc.targeted_uris && inc.targeted_uris[0]) ||
                                inc.attack_stages[0] ||
                                "/"}
                            </div>
                          </div>

                          <div className="rounded-lg border border-indigo-500/35 bg-indigo-500/10 p-2.5">
                            <div className="font-mono text-[10px] uppercase text-indigo-300">
                              MITRE ATT&amp;CK
                            </div>
                            <div className="mt-1 truncate font-mono text-[11px] text-[#F4F4F5]">
                              {inc.mitre_techniques && inc.mitre_techniques.length > 0
                                ? inc.mitre_techniques.map((m) => m.technique_id).join(", ")
                                : "T1190"}
                            </div>
                          </div>

                          <div className="rounded-lg border border-emerald-500/35 bg-emerald-500/10 p-2.5">
                            <div className="font-mono text-[10px] uppercase text-emerald-300">
                              SOAR Outcome
                            </div>
                            <div className="mt-1 font-mono text-[11px] uppercase text-[#F4F4F5]">
                              {inc.combined_verdict.replace(/_/g, " ")}
                            </div>
                          </div>
                        </div>
                      </div>
                    )}

                    <div className="divide-y divide-white/[0.06]">
                      {inc.alerts.map((alert) => (
                        <div
                          key={alert.alert_id}
                          className="flex flex-wrap items-center justify-between gap-3 px-6 py-3 text-xs hover:bg-white/[0.02]"
                        >
                          <div className="flex flex-wrap items-center gap-3">
                            <span className="font-mono text-[#F4F4F5]">{alert.alert_id}</span>
                            <span className="font-medium text-[#F4F4F5]">
                              {alert.display_title || alert.title}
                            </span>
                            <span className="font-mono text-[11px] text-[#71717A]">
                              {formatTimestamp(alert.timestamp)}
                            </span>
                          </div>
                          <button
                            type="button"
                            onClick={() => onSelectAndInvestigate(alert)}
                            className="inline-flex items-center gap-1 rounded-lg border border-white/[0.1] bg-[#0F0F12] px-2.5 py-1 text-xs font-medium text-[#F4F4F5] hover:border-indigo-500/40 hover:bg-indigo-500/15 hover:text-indigo-200"
                          >
                            Investigate
                            <ArrowRight className="h-3 w-3" />
                          </button>
                        </div>
                      ))}
                    </div>
                  </div>
                )}
              </div>
            );
          })}
        </div>
      )}
    </section>
  );
}

