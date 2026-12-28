"use client";

import { useEffect, useMemo, useState } from "react";
import {
  Activity,
  AlertTriangle,
  ArrowRight,
  Layers,
  Radio,
  Search,
  ShieldAlert,
} from "lucide-react";

import type { AlertInput, OpsKPIs, Severity } from "@/lib/api";
import { cn, formatMttc, getSlaStatus } from "@/lib/utils";

interface AlertQueueTabProps {
  alerts: AlertInput[];
  opsKpis: OpsKPIs | null;
  selectedAlertId: string;
  loading: boolean;
  isLiveData: boolean;
  autoRefresh: boolean;
  initialSearch?: string;
  onSelectAndInvestigate: (alert: AlertInput) => void;
}

const SEVERITY_STYLES: Record<Severity, { badge: string; rowBorder: string }> = {
  critical: {
    badge: "border-rose-500/35 bg-rose-500/10 text-rose-300",
    rowBorder: "border-l-rose-500",
  },
  high: {
    badge: "border-amber-500/35 bg-amber-500/10 text-amber-300",
    rowBorder: "border-l-amber-500",
  },
  medium: {
    badge: "border-yellow-500/25 bg-yellow-500/5 text-yellow-200/80",
    rowBorder: "border-l-slate-500",
  },
  low: {
    badge: "border-zinc-700 bg-[#14171d] text-zinc-400",
    rowBorder: "border-l-zinc-700",
  },
};

type SeverityFilter = "all" | "critical" | "high" | "medium";

export function AlertQueueTab({
  alerts,
  opsKpis,
  selectedAlertId,
  loading,
  isLiveData,
  initialSearch = "",
  onSelectAndInvestigate,
}: AlertQueueTabProps) {
  const [query, setQuery] = useState(initialSearch);

  useEffect(() => {
    if (initialSearch) setQuery(initialSearch);
  }, [initialSearch]);

  const [severityFilter, setSeverityFilter] = useState<SeverityFilter>("all");
  const [liveOnly, setLiveOnly] = useState(false);
  const [focusIdx, setFocusIdx] = useState<number>(0);

  const kpis = useMemo(() => {
    const liveCount = alerts.filter((a) => Boolean(a.is_live)).length;
    const critHighCount = alerts.filter(
      (a) => a.severity === "critical" || a.severity === "high"
    ).length;
    return {
      total: alerts.length,
      liveCount,
      critHighCount,
    };
  }, [alerts]);

  const filteredAlerts = useMemo(() => {
    const q = query.trim().toLowerCase();
    return alerts.filter((alert) => {
      if (liveOnly && !alert.is_live) return false;
      if (severityFilter !== "all" && alert.severity !== severityFilter) return false;
      if (!q) return true;
      const sip = String(alert.raw_payload.sip || alert.raw_payload.src_ip || "").toLowerCase();
      const title = (alert.display_title || alert.title).toLowerCase();
      return (
        alert.alert_id.toLowerCase().includes(q) ||
        title.includes(q) ||
        sip.includes(q) ||
        alert.source.toLowerCase().includes(q)
      );
    });
  }, [alerts, liveOnly, query, severityFilter]);

  useEffect(() => {
    setFocusIdx(0);
  }, [query, severityFilter, liveOnly]);

  useEffect(() => {
    function onKeyDown(e: KeyboardEvent) {
      if (e.metaKey || e.ctrlKey || e.altKey) return;
      const tag = (e.target as HTMLElement | null)?.tagName;
      if (tag === "INPUT" || tag === "TEXTAREA" || tag === "SELECT") return;
      if (filteredAlerts.length === 0) return;

      if (e.key === "j") {
        e.preventDefault();
        setFocusIdx((i) => Math.min(filteredAlerts.length - 1, i + 1));
      } else if (e.key === "k") {
        e.preventDefault();
        setFocusIdx((i) => Math.max(0, i - 1));
      } else if (e.key === "Enter") {
        const target = filteredAlerts[focusIdx];
        if (target) {
          e.preventDefault();
          onSelectAndInvestigate(target);
        }
      }
    }
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [filteredAlerts, focusIdx, onSelectAndInvestigate]);

  return (
    <section className="space-y-3">
      {/* Compact 4-Card KPI Strip */}
      <div className="grid gap-2.5 sm:grid-cols-2 xl:grid-cols-4">
        <div className="rounded-[3px] border border-zinc-800 bg-[#0f1115] px-3.5 py-2.5">
          <div className="flex items-center justify-between font-mono text-[10px] uppercase tracking-wider text-zinc-500">
            <span>Total Loaded Alerts</span>
            <Layers className="h-3.5 w-3.5 text-zinc-500" />
          </div>
          <div className="mt-1.5 flex items-baseline gap-2">
            <span className="font-mono text-xl font-semibold tabular-nums text-zinc-100">
              {loading ? "—" : kpis.total}
            </span>
            <span className="font-mono text-[10px] text-zinc-500">
              {isLiveData ? "SecAlertBench + Live" : "Fallback"}
            </span>
          </div>
        </div>

        <div className="rounded-[3px] border border-zinc-800 bg-[#0f1115] px-3.5 py-2.5">
          <div className="flex items-center justify-between font-mono text-[10px] uppercase tracking-wider text-zinc-500">
            <span>Live / Demo Stream</span>
            <Radio className="h-3.5 w-3.5 text-rose-400" />
          </div>
          <div className="mt-1.5 flex items-baseline gap-2">
            <span className="font-mono text-xl font-semibold tabular-nums text-zinc-100">
              {loading ? "—" : kpis.liveCount}
            </span>
            <span className="font-mono text-[10px] text-zinc-500">POST /api/ingest</span>
          </div>
        </div>

        <div className="rounded-[3px] border border-zinc-800 bg-[#0f1115] px-3.5 py-2.5">
          <div className="flex items-center justify-between font-mono text-[10px] uppercase tracking-wider text-zinc-500">
            <span>Critical / High</span>
            <ShieldAlert className="h-3.5 w-3.5 text-amber-400" />
          </div>
          <div className="mt-1.5 flex items-baseline gap-2">
            <span className="font-mono text-xl font-semibold tabular-nums text-zinc-100">
              {loading ? "—" : kpis.critHighCount}
            </span>
            <span className="font-mono text-[10px] text-zinc-500">priority queue</span>
          </div>
        </div>

        <div className="rounded-[3px] border border-zinc-800 bg-[#0f1115] px-3.5 py-2.5">
          <div className="flex items-center justify-between font-mono text-[10px] uppercase tracking-wider text-zinc-500">
            <span>SOC Ops KPIs</span>
            <Activity className="h-3.5 w-3.5 text-emerald-400" />
          </div>
          <div className="mt-1.5 grid grid-cols-3 gap-2 font-mono text-[11px] tabular-nums">
            <div>
              <div className="text-[10px] text-zinc-500">MTTC</div>
              <div className="font-semibold text-zinc-100">
                {formatMttc(opsKpis?.avg_mttc_seconds)}
              </div>
            </div>
            <div>
              <div className="text-[10px] text-zinc-500">Incidents</div>
              <div className="font-semibold text-indigo-300">
                {opsKpis?.open_incidents ?? 0}
              </div>
            </div>
            <div>
              <div className="text-[10px] text-zinc-500">Auto-Triaged</div>
              <div className="font-semibold text-emerald-300">
                {opsKpis?.auto_triaged_pct !== null &&
                opsKpis?.auto_triaged_pct !== undefined
                  ? `${opsKpis.auto_triaged_pct}%`
                  : "—"}
              </div>
            </div>
          </div>
        </div>
      </div>

      {/* Compact Search & Filter Toolbar */}
      <div className="flex flex-wrap items-center justify-between gap-2 rounded-[3px] border border-zinc-800 bg-[#0f1115] p-2">
        <div className="relative min-w-[240px] flex-1">
          <Search className="pointer-events-none absolute left-2.5 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-zinc-500" />
          <input
            type="text"
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            placeholder="Filter by Alert ID, title, source IP, or protocol (j/k + Enter)..."
            className="h-7 w-full rounded-[2px] border border-zinc-800 bg-[#09090b] pl-8 pr-3 font-mono text-xs text-zinc-100 placeholder:text-zinc-600 focus:border-indigo-500/60 focus:outline-none"
          />
        </div>

        <div className="flex flex-wrap items-center gap-1">
          {(["all", "critical", "high", "medium"] as SeverityFilter[]).map((sev) => (
            <button
              key={sev}
              type="button"
              onClick={() => setSeverityFilter(sev)}
              className={cn(
                "h-7 rounded-[2px] border px-2.5 font-mono text-[11px] uppercase transition-colors duration-150",
                severityFilter === sev
                  ? "border-indigo-500/50 bg-indigo-500/15 text-indigo-200"
                  : "border-zinc-800 bg-[#09090b] text-zinc-400 hover:text-zinc-200"
              )}
            >
              {sev}
            </button>
          ))}

          <button
            type="button"
            onClick={() => setLiveOnly((v) => !v)}
            className={cn(
              "ml-1 inline-flex h-7 items-center gap-1.5 rounded-[2px] border px-2.5 font-mono text-[11px] uppercase transition-colors duration-150",
              liveOnly
                ? "border-rose-500/45 bg-rose-500/15 text-rose-200"
                : "border-zinc-800 bg-[#09090b] text-zinc-400 hover:text-zinc-200"
            )}
          >
            <span
              className={cn(
                "h-1.5 w-1.5 rounded-full",
                liveOnly ? "animate-pulse bg-rose-400" : "bg-zinc-600"
              )}
            />
            Live Only
          </button>
        </div>
      </div>

      {/* High-Density Triage Table */}
      <div className="overflow-hidden rounded-[3px] border border-zinc-800 bg-[#0f1115]">
        {loading ? (
          <div className="divide-y divide-zinc-800/80 p-3">
            {Array.from({ length: 8 }).map((_, idx) => (
              <div key={idx} className="flex items-center justify-between py-2">
                <div className="flex items-center gap-3">
                  <div className="h-3.5 w-20 animate-pulse rounded-[2px] bg-zinc-800" />
                  <div className="h-3.5 w-72 animate-pulse rounded-[2px] bg-zinc-800" />
                </div>
                <div className="h-5 w-20 animate-pulse rounded-[2px] bg-zinc-800" />
              </div>
            ))}
          </div>
        ) : filteredAlerts.length === 0 ? (
          <div className="flex flex-col items-center justify-center gap-1.5 py-10 text-center">
            <AlertTriangle className="h-5 w-5 text-zinc-500" />
            <p className="text-xs font-medium text-zinc-200">No matching alerts</p>
            <p className="font-mono text-[11px] text-zinc-500">
              Adjust your search query or severity filters.
            </p>
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="border-b border-zinc-800 bg-[#14171d] font-mono text-[10px] uppercase tracking-wider text-zinc-400">
                <tr>
                  <th className="py-2 pl-3 pr-2">Alert ID</th>
                  <th className="px-2.5 py-2">Detection / MITRE</th>
                  <th className="px-2.5 py-2">Severity</th>
                  <th className="px-2.5 py-2">SLA / State</th>
                  <th className="px-2.5 py-2">Source IP</th>
                  <th className="px-2.5 py-2">Proto</th>
                  <th className="py-2 pl-2 pr-3 text-right">Triage</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-zinc-800/70">
                {filteredAlerts.map((alert, idx) => {
                  const isSelected = alert.alert_id === selectedAlertId;
                  const isFocused = idx === focusIdx;
                  const sev = SEVERITY_STYLES[alert.severity];
                  const sip = String(
                    alert.raw_payload.sip || alert.raw_payload.src_ip || "—"
                  );
                  const isDynamicStream = Boolean(alert.is_live || alert.is_demo);
                  const sla = isDynamicStream
                    ? getSlaStatus(alert.severity, alert.timestamp, alert.review_status)
                    : null;

                  return (
                    <tr
                      key={alert.alert_id}
                      onClick={() => onSelectAndInvestigate(alert)}
                      className={cn(
                        "group cursor-pointer border-l-2 transition-colors duration-100",
                        sev.rowBorder,
                        isFocused
                          ? "bg-[#1a1f29]"
                          : isSelected
                            ? "bg-[#161a23]"
                            : "hover:bg-[#14171d]"
                      )}
                    >
                      <td className="whitespace-nowrap py-1.5 pl-2.5 pr-2 font-mono text-[11px] tabular-nums text-zinc-200">
                        <div className="flex items-center gap-1.5">
                          <span>{alert.alert_id}</span>
                          {alert.is_demo ? (
                            <span className="rounded-[2px] border border-indigo-500/40 bg-indigo-500/15 px-1.5 py-0.5 text-[9px] font-semibold uppercase text-indigo-300">
                              DEMO
                            </span>
                          ) : (
                            alert.is_live && (
                              <span className="rounded-[2px] border border-rose-500/40 bg-rose-500/15 px-1.5 py-0.5 text-[9px] font-semibold uppercase text-rose-300">
                                LIVE
                              </span>
                            )
                          )}
                        </div>
                      </td>

                      <td className="max-w-md px-2.5 py-1.5">
                        <div className="flex items-center gap-2">
                          <span className="truncate font-medium text-zinc-100">
                            {alert.display_title || alert.title}
                          </span>
                          {alert.mitre_techniques && alert.mitre_techniques.length > 0 && (
                            <div className="hidden shrink-0 items-center gap-1 xl:flex">
                              {alert.mitre_techniques.slice(0, 2).map((m) => (
                                <span
                                  key={m.technique_id}
                                  className="rounded-[2px] border border-zinc-800 bg-[#09090b] px-1.5 py-0.5 font-mono text-[9px] tabular-nums text-zinc-400"
                                >
                                  {m.technique_id}
                                </span>
                              ))}
                            </div>
                          )}
                        </div>
                      </td>

                      <td className="whitespace-nowrap px-2.5 py-1.5">
                        <span
                          className={cn(
                            "inline-block rounded-[2px] border px-1.5 py-0.5 font-mono text-[10px] font-medium uppercase",
                            sev.badge
                          )}
                        >
                          {alert.severity}
                        </span>
                      </td>

                      <td className="whitespace-nowrap px-2.5 py-1.5">
                        {isDynamicStream && sla ? (
                          <div className="flex items-center gap-1.5 font-mono text-[10px] tabular-nums">
                            <span
                              className={cn(
                                "rounded-[2px] border px-1.5 py-0.5",
                                sla.tone === "breach" &&
                                  "border-rose-500/40 bg-rose-500/15 text-rose-300",
                                sla.tone === "warn" &&
                                  "border-amber-500/40 bg-amber-500/15 text-amber-300",
                                sla.tone === "closed" &&
                                  "border-emerald-500/35 bg-emerald-500/10 text-emerald-300",
                                sla.tone === "ok" &&
                                  "border-zinc-700 bg-[#09090b] text-zinc-300"
                              )}
                            >
                              {sla.label}
                            </span>
                            <span className="uppercase text-zinc-500">
                              {(alert.review_status || "open").replace("_", " ")}
                            </span>
                          </div>
                        ) : (
                          <span className="rounded-[2px] border border-zinc-800 bg-[#09090b] px-1.5 py-0.5 font-mono text-[10px] uppercase text-zinc-500">
                            SAMPLE
                          </span>
                        )}
                      </td>

                      <td className="whitespace-nowrap px-2.5 py-1.5 font-mono text-[11px] tabular-nums text-zinc-300">
                        {sip}
                      </td>

                      <td className="whitespace-nowrap px-2.5 py-1.5 font-mono text-[11px] text-zinc-500">
                        {alert.source}
                      </td>

                      <td className="whitespace-nowrap py-1.5 pl-2 pr-3 text-right">
                        <button
                          type="button"
                          onClick={(e) => {
                            e.stopPropagation();
                            onSelectAndInvestigate(alert);
                          }}
                          className="inline-flex h-6 items-center gap-1 whitespace-nowrap rounded-[2px] border border-zinc-700 bg-[#09090b] px-2 font-mono text-[11px] font-medium text-zinc-200 transition-colors duration-100 group-hover:border-indigo-500/50 group-hover:bg-indigo-500/15 group-hover:text-indigo-200"
                        >
                          Investigate
                          <ArrowRight className="h-3 w-3" />
                        </button>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </section>
  );
}
