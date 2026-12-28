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
  high: "border-amber-500/35 bg-amber-500/10 text-amber-300",
  medium: "border-yellow-500/25 bg-yellow-500/5 text-yellow-200/80",
  low: "border-zinc-700 bg-[#14171d] text-zinc-400",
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
    <section className="space-y-3">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div>
          <h2 className="text-sm font-semibold text-zinc-100">
            Correlated Security Incidents
          </h2>
          <p className="text-xs text-zinc-400">
            Live/demo alerts sharing the same source IP within a 60-minute window.
          </p>
        </div>
        <span className="rounded-[2px] border border-zinc-800 bg-[#0f1115] px-2.5 py-1 font-mono text-[11px] tabular-nums text-zinc-400">
          {loading ? "Loading..." : `${incidents.length} correlated incident(s)`}
        </span>
      </div>

      {loading ? (
        <div className="space-y-2">
          {Array.from({ length: 3 }).map((_, i) => (
            <div
              key={i}
              className="h-20 animate-pulse rounded-[3px] border border-zinc-800 bg-[#0f1115]"
            />
          ))}
        </div>
      ) : incidents.length === 0 ? (
        <div className="flex flex-col items-center justify-center gap-2 rounded-[3px] border border-zinc-800 bg-[#0f1115] py-12 text-center">
          <Layers className="h-5 w-5 text-zinc-500" />
          <p className="text-xs font-medium text-zinc-200">No correlated incidents yet</p>
          <p className="max-w-md font-mono text-[11px] text-zinc-500">
            Launch a Demo or send live traffic via POST /api/ingest to see multi-alert
            campaigns correlated by source IP.
          </p>
        </div>
      ) : (
        <div className="space-y-2">
          {incidents.map((inc) => {
            const isExpanded = expandedId === inc.incident_id;
            return (
              <div
                key={inc.incident_id}
                className="overflow-hidden rounded-[3px] border border-zinc-800 bg-[#0f1115]"
              >
                <button
                  type="button"
                  onClick={() =>
                    setExpandedId((prev) =>
                      prev === inc.incident_id ? null : inc.incident_id
                    )
                  }
                  className="flex w-full flex-wrap items-center justify-between gap-3 px-3.5 py-2.5 text-left transition-colors duration-100 hover:bg-[#14171d]"
                >
                  <div className="flex items-start gap-2.5">
                    {isExpanded ? (
                      <ChevronDown className="mt-0.5 h-4 w-4 text-zinc-500" />
                    ) : (
                      <ChevronRight className="mt-0.5 h-4 w-4 text-zinc-500" />
                    )}
                    <div className="space-y-1">
                      <div className="flex flex-wrap items-center gap-1.5">
                        <span className="font-mono text-xs font-semibold tabular-nums text-indigo-300">
                          {inc.incident_id}
                        </span>
                        {inc.is_demo && (
                          <span className="rounded-[2px] border border-indigo-500/40 bg-indigo-500/15 px-1.5 py-0.5 font-mono text-[9px] font-semibold uppercase text-indigo-300">
                            DEMO
                          </span>
                        )}
                        <span
                          className={cn(
                            "rounded-[2px] border px-1.5 py-0.5 font-mono text-[10px] font-medium uppercase",
                            SEV_STYLE[inc.severity]
                          )}
                        >
                          {inc.severity}
                        </span>
                        <span className="rounded-[2px] border border-zinc-800 bg-[#09090b] px-2 py-0.5 font-mono text-[11px] tabular-nums text-zinc-200">
                          sip: {inc.sip}
                        </span>
                        <span className="rounded-[2px] border border-zinc-800 bg-[#09090b] px-2 py-0.5 font-mono text-[10px] uppercase text-zinc-400">
                          {inc.combined_verdict.replace(/_/g, " ")}
                        </span>
                      </div>

                      <div className="flex flex-wrap gap-1">
                        {inc.attack_stages.map((stage) => (
                          <span
                            key={stage}
                            className="rounded-[2px] border border-zinc-800/80 bg-[#09090b] px-1.5 py-0.5 text-[11px] text-zinc-400"
                          >
                            {stage}
                          </span>
                        ))}
                      </div>
                    </div>
                  </div>

                  <div className="flex items-center gap-3 text-right text-xs">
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
                      className="inline-flex h-6 items-center gap-1 rounded-[2px] border border-zinc-700 bg-[#09090b] px-2 font-mono text-[11px] text-zinc-200 hover:border-indigo-500/40"
                    >
                      <Download className="h-3 w-3" />
                      Export .md
                    </span>
                    <div>
                      <div className="flex items-center justify-end gap-1 font-mono text-[11px] tabular-nums text-zinc-200">
                        <ShieldAlert className="h-3 w-3 text-rose-400" />
                        {inc.alert_count} alert{inc.alert_count === 1 ? "" : "s"}
                      </div>
                      <div className="mt-0.5 flex items-center gap-1 font-mono text-[10px] tabular-nums text-zinc-500">
                        <Clock className="h-2.5 w-2.5" />
                        {formatTimestamp(inc.last_seen)}
                      </div>
                    </div>
                  </div>
                </button>

                {isExpanded && (
                  <div className="border-t border-zinc-800 bg-[#09090b]">
                    <div className="flex flex-wrap items-center justify-between gap-2 border-b border-zinc-800/80 px-5 py-2 text-[11px]">
                      <div className="flex flex-wrap items-center gap-1.5">
                        {(inc.mitre_techniques || []).map((m) => (
                          <span
                            key={m.technique_id}
                            className="rounded-[2px] border border-indigo-500/30 bg-indigo-500/10 px-1.5 py-0.5 font-mono text-[10px] text-indigo-200"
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
                        className="rounded-[2px] border border-zinc-800 bg-[#0f1115] px-2 py-0.5 font-mono text-[10px] text-zinc-400 hover:text-zinc-200"
                      >
                        {(graphVisible[inc.incident_id] ?? true)
                          ? "Hide Attack Graph"
                          : "Show Attack Graph"}
                      </button>
                    </div>

                    {(graphVisible[inc.incident_id] ?? true) && (
                      <div className="overflow-x-auto border-b border-zinc-800/80 px-5 py-3">
                        <div className="grid min-w-[640px] grid-cols-4 items-center gap-2.5 text-xs">
                          <div className="rounded-[3px] border border-rose-500/35 bg-rose-500/10 p-2">
                            <div className="font-mono text-[9px] uppercase text-rose-300">
                              Source Entity
                            </div>
                            <div className="mt-0.5 font-mono text-[11px] font-semibold tabular-nums text-zinc-100">
                              {inc.sip}
                            </div>
                          </div>

                          <div className="rounded-[3px] border border-zinc-800 bg-[#0f1115] p-2">
                            <div className="font-mono text-[9px] uppercase text-zinc-500">
                              Targeted URIs / Rules
                            </div>
                            <div className="mt-0.5 truncate font-mono text-[11px] text-zinc-200">
                              {(inc.targeted_uris && inc.targeted_uris[0]) ||
                                inc.attack_stages[0] ||
                                "/"}
                            </div>
                          </div>

                          <div className="rounded-[3px] border border-indigo-500/35 bg-indigo-500/10 p-2">
                            <div className="font-mono text-[9px] uppercase text-indigo-300">
                              MITRE ATT&amp;CK
                            </div>
                            <div className="mt-0.5 truncate font-mono text-[11px] tabular-nums text-zinc-100">
                              {inc.mitre_techniques && inc.mitre_techniques.length > 0
                                ? inc.mitre_techniques.map((m) => m.technique_id).join(", ")
                                : "T1190"}
                            </div>
                          </div>

                          <div className="rounded-[3px] border border-emerald-500/35 bg-emerald-500/10 p-2">
                            <div className="font-mono text-[9px] uppercase text-emerald-300">
                              SOAR Outcome
                            </div>
                            <div className="mt-0.5 font-mono text-[11px] uppercase text-zinc-100">
                              {inc.combined_verdict.replace(/_/g, " ")}
                            </div>
                          </div>
                        </div>
                      </div>
                    )}

                    <div className="divide-y divide-zinc-800/70">
                      {inc.alerts.map((alert) => (
                        <div
                          key={alert.alert_id}
                          className="flex flex-wrap items-center justify-between gap-2 px-5 py-2 text-xs hover:bg-[#14171d]"
                        >
                          <div className="flex flex-wrap items-center gap-2.5">
                            <span className="font-mono text-[11px] tabular-nums text-zinc-200">
                              {alert.alert_id}
                            </span>
                            <span className="font-medium text-zinc-100">
                              {alert.display_title || alert.title}
                            </span>
                            <span className="font-mono text-[10px] tabular-nums text-zinc-500">
                              {formatTimestamp(alert.timestamp)}
                            </span>
                          </div>
                          <button
                            type="button"
                            onClick={() => onSelectAndInvestigate(alert)}
                            className="inline-flex h-6 items-center gap-1 whitespace-nowrap rounded-[2px] border border-zinc-700 bg-[#0f1115] px-2 font-mono text-[11px] font-medium text-zinc-200 hover:border-indigo-500/50 hover:bg-indigo-500/15 hover:text-indigo-200"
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
