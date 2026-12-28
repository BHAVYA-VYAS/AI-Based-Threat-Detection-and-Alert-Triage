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

const SEVERITY_BADGE: Record<Severity, { pill: string; dot: string; leftBar: string }> = {
  critical: {
    pill: "border-rose-500/30 bg-rose-500/10 text-rose-300",
    dot: "bg-rose-400",
    leftBar: "bg-rose-500",
  },
  high: {
    pill: "border-orange-500/30 bg-orange-500/10 text-orange-300",
    dot: "bg-orange-400",
    leftBar: "bg-orange-500",
  },
  medium: {
    pill: "border-amber-500/30 bg-amber-500/10 text-amber-300",
    dot: "bg-amber-400",
    leftBar: "bg-amber-500",
  },
  low: {
    pill: "border-emerald-500/30 bg-emerald-500/10 text-emerald-300",
    dot: "bg-emerald-400",
    leftBar: "bg-emerald-500",
  },
};

type SeverityFilter = "all" | "critical" | "high" | "medium";

export function AlertQueueTab({
  alerts,
  opsKpis,
  selectedAlertId,
  loading,
  isLiveData,
  autoRefresh,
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
    <section className="space-y-5">
      {/* 4-Card KPI Strip computed from real API data */}
      <div className="grid gap-3 sm:grid-cols-2 xl:grid-cols-4">
        <div className="rounded-xl border border-white/[0.08] bg-[#0F0F12] p-4 transition-colors duration-150 hover:bg-[#141418]">
          <div className="flex items-center justify-between text-xs text-[#A1A1AA]">
            <span>Total Loaded Alerts</span>
            <Layers className="h-3.5 w-3.5 text-[#71717A]" />
          </div>
          <div className="mt-2 flex items-baseline gap-2">
            <span className="font-mono text-2xl font-semibold tabular-nums text-[#F4F4F5]">
              {loading ? "—" : kpis.total}
            </span>
            <span className="text-[11px] text-[#71717A]">
              {isLiveData ? "SecAlertBench + Live" : "Fallback samples"}
            </span>
          </div>
        </div>

        <div className="rounded-xl border border-white/[0.08] bg-[#0F0F12] p-4 transition-colors duration-150 hover:bg-[#141418]">
          <div className="flex items-center justify-between text-xs text-[#A1A1AA]">
            <span>Live Stream Alerts</span>
            <Radio className="h-3.5 w-3.5 text-rose-400" />
          </div>
          <div className="mt-2 flex items-baseline gap-2">
            <span className="font-mono text-2xl font-semibold tabular-nums text-[#F4F4F5]">
              {loading ? "—" : kpis.liveCount}
            </span>
            <span className="text-[11px] text-[#71717A]">via POST /api/ingest</span>
          </div>
        </div>

        <div className="rounded-xl border border-white/[0.08] bg-[#0F0F12] p-4 transition-colors duration-150 hover:bg-[#141418]">
          <div className="flex items-center justify-between text-xs text-[#A1A1AA]">
            <span>Critical / High Severity</span>
            <ShieldAlert className="h-3.5 w-3.5 text-amber-400" />
          </div>
          <div className="mt-2 flex items-baseline gap-2">
            <span className="font-mono text-2xl font-semibold tabular-nums text-[#F4F4F5]">
              {loading ? "—" : kpis.critHighCount}
            </span>
            <span className="text-[11px] text-[#71717A]">priority triage queue</span>
          </div>
        </div>

        <div className="rounded-xl border border-white/[0.08] bg-[#0F0F12] p-4 transition-colors duration-150 hover:bg-[#141418]">
          <div className="flex items-center justify-between text-xs text-[#A1A1AA]">
            <span>Stream &amp; Ops KPIs</span>
            <Activity className="h-3.5 w-3.5 text-emerald-400" />
          </div>
          <div className="mt-2 flex items-center justify-between gap-2 text-xs">
            <span className="font-mono text-[#F4F4F5]">
              MTTC: {formatMttc(opsKpis?.avg_mttc_seconds)}
            </span>
            <span className="font-mono text-indigo-300">
              Inc: {opsKpis?.open_incidents ?? 0}
            </span>
            <span className="font-mono text-emerald-300">
              Auto:{" "}
              {opsKpis?.auto_triaged_pct !== null &&
              opsKpis?.auto_triaged_pct !== undefined
                ? `${opsKpis.auto_triaged_pct}%`
                : "—"}
            </span>
          </div>
          <div className="mt-1 flex items-center gap-1.5 text-[11px] text-[#71717A]">
            <span
              className={cn(
                "h-1.5 w-1.5 rounded-full",
                autoRefresh ? "animate-pulse bg-emerald-400" : "bg-[#71717A]"
              )}
            />
            <span>{autoRefresh ? "Auto-Refresh 5s ON" : "Manual Refresh"}</span>
          </div>
        </div>
      </div>

      {/* Search & Filter Toolbar */}
      <div className="flex flex-wrap items-center justify-between gap-3 rounded-xl border border-white/[0.08] bg-[#0F0F12] p-3">
        <div className="relative min-w-[240px] flex-1">
          <Search className="pointer-events-none absolute left-3 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-[#71717A]" />
          <input
            type="text"
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            placeholder="Search by Alert ID, title, source IP, or protocol..."
            className="w-full rounded-lg border border-white/[0.08] bg-[#0B0B0D] py-1.5 pl-9 pr-3 text-xs text-[#F4F4F5] placeholder:text-[#71717A] focus:border-indigo-500/50 focus:outline-none"
          />
        </div>

        <div className="flex flex-wrap items-center gap-1.5">
          {(["all", "critical", "high", "medium"] as SeverityFilter[]).map((sev) => (
            <button
              key={sev}
              type="button"
              onClick={() => setSeverityFilter(sev)}
              className={cn(
                "rounded-lg border px-2.5 py-1 text-xs font-medium capitalize transition-colors duration-150",
                severityFilter === sev
                  ? "border-indigo-500/40 bg-indigo-500/15 text-indigo-200"
                  : "border-white/[0.08] bg-[#0B0B0D] text-[#A1A1AA] hover:text-[#F4F4F5]"
              )}
            >
              {sev}
            </button>
          ))}

          <button
            type="button"
            onClick={() => setLiveOnly((v) => !v)}
            className={cn(
              "ml-1 inline-flex items-center gap-1.5 rounded-lg border px-2.5 py-1 text-xs font-medium transition-colors duration-150",
              liveOnly
                ? "border-rose-500/40 bg-rose-500/15 text-rose-200"
                : "border-white/[0.08] bg-[#0B0B0D] text-[#A1A1AA] hover:text-[#F4F4F5]"
            )}
          >
            <span
              className={cn(
                "h-1.5 w-1.5 rounded-full",
                liveOnly ? "animate-pulse bg-rose-400" : "bg-[#71717A]"
              )}
            />
            Live Only
          </button>
        </div>
      </div>

      {/* High-Density Triage Table */}
      <div className="overflow-hidden rounded-xl border border-white/[0.08] bg-[#0F0F12]">
        {loading ? (
          <div className="divide-y divide-white/[0.06] p-4">
            {Array.from({ length: 6 }).map((_, idx) => (
              <div key={idx} className="flex items-center justify-between py-3.5">
                <div className="flex items-center gap-4">
                  <div className="h-4 w-20 animate-pulse rounded bg-white/[0.06]" />
                  <div className="h-4 w-64 animate-pulse rounded bg-white/[0.06]" />
                </div>
                <div className="h-6 w-24 animate-pulse rounded bg-white/[0.06]" />
              </div>
            ))}
          </div>
        ) : filteredAlerts.length === 0 ? (
          <div className="flex flex-col items-center justify-center gap-2 py-14 text-center">
            <AlertTriangle className="h-6 w-6 text-[#71717A]" />
            <p className="text-sm font-medium text-[#F4F4F5]">No matching alerts</p>
            <p className="text-xs text-[#71717A]">
              Adjust your search query or severity filters to view queued alerts.
            </p>
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-sm">
              <thead className="border-b border-white/[0.08] bg-[#0B0B0D] text-[11px] font-medium uppercase tracking-wider text-[#71717A]">
                <tr>
                  <th className="py-3 pl-4 pr-3">Alert ID</th>
                  <th className="px-3 py-3">Detection</th>
                  <th className="px-3 py-3">Severity</th>
                  <th className="px-3 py-3">SLA / Case</th>
                  <th className="px-3 py-3">Source IP</th>
                  <th className="px-3 py-3">Proto</th>
                  <th className="py-3 pl-3 pr-4 text-right">Triage</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-white/[0.06]">
                {filteredAlerts.map((alert, idx) => {
                  const isSelected = alert.alert_id === selectedAlertId;
                  const isFocused = idx === focusIdx;
                  const sev = SEVERITY_BADGE[alert.severity];
                  const sip = String(
                    alert.raw_payload.sip || alert.raw_payload.src_ip || "—"
                  );
                  const sla = getSlaStatus(
                    alert.severity,
                    alert.timestamp,
                    alert.review_status
                  );
                  return (
                    <tr
                      key={alert.alert_id}
                      onClick={() => onSelectAndInvestigate(alert)}
                      className={cn(
                        "group cursor-pointer transition-colors duration-150",
                        isFocused
                          ? "bg-indigo-500/[0.12]"
                          : isSelected
                            ? "bg-indigo-500/[0.07]"
                            : "hover:bg-[#141418]"
                      )}
                    >
                      <td className="relative py-3.5 pl-4 pr-3 font-mono text-xs tabular-nums text-[#F4F4F5]">
                        <span
                          className={cn(
                            "absolute left-0 top-2 bottom-2 w-[2px] rounded-r",
                            sev.leftBar
                          )}
                        />
                        <div className="flex items-center gap-2">
                          <span>{alert.alert_id}</span>
                          {alert.is_demo ? (
                            <span className="inline-flex items-center rounded-full border border-indigo-500/40 bg-indigo-500/15 px-2 py-0.5 text-[10px] font-semibold uppercase tracking-wider text-indigo-300">
                              DEMO
                            </span>
                          ) : (
                            alert.is_live && (
                              <span className="inline-flex items-center gap-1 rounded-full border border-rose-500/40 bg-rose-500/15 px-2 py-0.5 text-[10px] font-semibold uppercase tracking-wider text-rose-300">
                                <span className="h-1.5 w-1.5 animate-pulse rounded-full bg-rose-400" />
                                LIVE
                              </span>
                            )
                          )}
                        </div>
                      </td>
                      <td className="max-w-md px-3 py-3.5 font-medium text-[#F4F4F5]">
                        <span className="line-clamp-1">
                          {alert.display_title || alert.title}
                        </span>
                        {alert.mitre_techniques && alert.mitre_techniques.length > 0 && (
                          <div className="mt-1 flex flex-wrap gap-1">
                            {alert.mitre_techniques.slice(0, 2).map((m) => (
                              <span
                                key={m.technique_id}
                                className="rounded border border-white/[0.08] bg-[#0B0B0D] px-1.5 py-0.5 font-mono text-[10px] text-[#A1A1AA]"
                              >
                                {m.technique_id}
                              </span>
                            ))}
                          </div>
                        )}
                      </td>
                      <td className="px-3 py-3.5">
                        <span
                          className={cn(
                            "inline-flex items-center gap-1.5 rounded-full border px-2.5 py-0.5 text-[11px] font-medium uppercase",
                            sev.pill
                          )}
                        >
                          <span className={cn("h-1.5 w-1.5 rounded-full", sev.dot)} />
                          {alert.severity}
                        </span>
                      </td>
                      <td className="px-3 py-3.5">
                        <div className="flex flex-wrap items-center gap-1.5">
                          <span
                            className={cn(
                              "rounded border px-1.5 py-0.5 font-mono text-[10px] tabular-nums",
                              sla.tone === "breach" &&
                                "border-rose-500/40 bg-rose-500/15 text-rose-300",
                              sla.tone === "warn" &&
                                "border-amber-500/40 bg-amber-500/15 text-amber-300",
                              sla.tone === "closed" &&
                                "border-emerald-500/30 bg-emerald-500/10 text-emerald-300",
                              sla.tone === "ok" &&
                                "border-white/[0.08] bg-[#0B0B0D] text-[#A1A1AA]"
                            )}
                          >
                            {sla.label}
                          </span>
                          <span className="font-mono text-[10px] uppercase text-[#71717A]">
                            {(alert.review_status || "open").replace("_", " ")}
                          </span>
                        </div>
                      </td>
                      <td className="px-3 py-3.5 font-mono text-xs tabular-nums text-[#A1A1AA]">
                        {sip}
                      </td>
                      <td className="px-3 py-3.5 font-mono text-xs text-[#71717A]">
                        {alert.source}
                      </td>
                      <td className="py-3.5 pl-3 pr-4 text-right">
                        <button
                          type="button"
                          onClick={(e) => {
                            e.stopPropagation();
                            onSelectAndInvestigate(alert);
                          }}
                          className="inline-flex items-center gap-1 rounded-lg border border-white/[0.1] bg-[#0B0B0D] px-2.5 py-1 text-xs font-medium text-[#F4F4F5] transition-colors duration-150 group-hover:border-indigo-500/40 group-hover:bg-indigo-500/15 group-hover:text-indigo-200"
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
