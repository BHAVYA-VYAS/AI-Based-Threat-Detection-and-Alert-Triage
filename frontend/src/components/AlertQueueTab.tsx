"use client";

import { useEffect, useMemo, useState } from "react";
import {
  Activity,
  AlertTriangle,
  ArrowDown,
  ArrowRight,
  ArrowUp,
  Check,
  History,
  Layers,
  Radio,
  Search,
  ShieldAlert,
} from "lucide-react";
import { toast } from "sonner";

import {
  updateAlertReview,
  type AlertInput,
  type AnalystFeedback,
  type OpsKPIs,
  type ReviewStatus,
  type Severity,
} from "@/lib/api";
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
  onOpenHistoryTab?: () => void;
  onAlertReviewUpdated?: (
    alertId: string,
    review_status: ReviewStatus,
    analyst_feedback: AnalystFeedback | null,
    reviewed_at: string | null
  ) => void;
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
type SortMode = "time_desc" | "time_asc" | "name_asc" | "name_desc" | "severity";

const HISTORY_STATUSES = new Set<string>([
  "investigated",
  "resolved",
  "false_positive",
  "contained",
]);

const SEVERITY_ORDER: Record<Severity, number> = {
  critical: 4,
  high: 3,
  medium: 2,
  low: 1,
};

function isHistoryAlert(alert: AlertInput): boolean {
  return HISTORY_STATUSES.has(alert.review_status || "open");
}

function parseEpochMs(ts?: string | null): number | null {
  if (!ts) return null;
  const ms = Date.parse(ts);
  return Number.isNaN(ms) ? null : ms;
}

function formatRelativeAge(ms: number): string {
  const diffSec = Math.max(0, Math.floor((Date.now() - ms) / 1000));
  if (diffSec < 60) return `${diffSec}s ago`;
  const mins = Math.floor(diffSec / 60);
  if (mins < 60) return `${mins}m ago`;
  const hrs = Math.floor(mins / 60);
  if (hrs < 24) return `${hrs}h ago`;
  const days = Math.floor(hrs / 24);
  return `${days}d ago`;
}

function formatLocalCompactTime(ts?: string | null): {
  label: string;
  tooltip: string;
} {
  const ms = parseEpochMs(ts);
  if (ms === null || !ts) {
    return { label: "—", tooltip: "No arrival timestamp (static benchmark sample)" };
  }
  const d = new Date(ms);
  const datePart = d.toLocaleDateString(undefined, {
    day: "2-digit",
    month: "short",
  });
  const timePart = d.toLocaleTimeString(undefined, {
    hour: "2-digit",
    minute: "2-digit",
    second: "2-digit",
    hour12: false,
  });
  return {
    label: `${datePart}, ${timePart}`,
    tooltip: `${ts} (${formatRelativeAge(ms)})`,
  };
}

export function AlertQueueTab({
  alerts,
  opsKpis,
  selectedAlertId,
  loading,
  isLiveData,
  autoRefresh: _autoRefresh,
  initialSearch = "",
  onSelectAndInvestigate,
  onOpenHistoryTab,
  onAlertReviewUpdated,
}: AlertQueueTabProps) {
  const [query, setQuery] = useState(initialSearch);

  useEffect(() => {
    if (initialSearch) setQuery(initialSearch);
  }, [initialSearch]);

  const [sortMode, setSortMode] = useState<SortMode>("time_desc");
  const [severityFilter, setSeverityFilter] = useState<SeverityFilter>("all");
  const [liveOnly, setLiveOnly] = useState(false);
  const [realOnly, setRealOnly] = useState(true);
  const [focusIdx, setFocusIdx] = useState<number>(0);
  const [busyAlertId, setBusyAlertId] = useState<string | null>(null);

  const kpis = useMemo(() => {
    const activeCount = alerts.filter((a) => !isHistoryAlert(a)).length;
    const historyCount = alerts.length - activeCount;
    const phishCount = alerts.filter(
      (a) => a.source.toUpperCase() === "PHISHING-ANALYSER"
    ).length;
    const realCount = alerts.filter((a) =>
      Boolean(
        a.is_live &&
          !a.is_demo &&
          a.source.toUpperCase() !== "PHISHING-ANALYSER"
      )
    ).length;
    const demoCount = alerts.filter((a) => Boolean(a.is_demo)).length;
    const benchCount = alerts.filter((a) => !a.is_live && !a.is_demo).length;
    const liveCount = realCount + demoCount + phishCount;
    const critHighCount = alerts.filter(
      (a) => a.severity === "critical" || a.severity === "high"
    ).length;
    return {
      total: alerts.length,
      activeCount,
      historyCount,
      realCount,
      phishCount,
      demoCount,
      benchCount,
      liveCount,
      critHighCount,
    };
  }, [alerts]);

  const filteredAlerts = useMemo(() => {
    const q = query.trim().toLowerCase();
    const list = alerts.filter((alert) => {
      if (isHistoryAlert(alert)) return false;
      if (
        realOnly &&
        (!alert.is_live ||
          alert.is_demo ||
          alert.source.toUpperCase() === "PHISHING-ANALYSER")
      ) {
        return false;
      }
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

    const sorted = [...list].sort((a, b) => {
      if (sortMode === "time_desc" || sortMode === "time_asc") {
        const tsA = parseEpochMs(a.timestamp);
        const tsB = parseEpochMs(b.timestamp);
        if (tsA === null && tsB === null) {
          return a.alert_id.localeCompare(b.alert_id);
        }
        if (tsA === null) return 1;
        if (tsB === null) return -1;
        const diff = sortMode === "time_desc" ? tsB - tsA : tsA - tsB;
        return diff !== 0 ? diff : a.alert_id.localeCompare(b.alert_id);
      }

      if (sortMode === "name_asc" || sortMode === "name_desc") {
        const nameA = (a.display_title || a.title).toLowerCase();
        const nameB = (b.display_title || b.title).toLowerCase();
        const cmp = nameA.localeCompare(nameB);
        const ordered = sortMode === "name_asc" ? cmp : -cmp;
        return ordered !== 0 ? ordered : a.alert_id.localeCompare(b.alert_id);
      }

      // severity
      const sevDiff = SEVERITY_ORDER[b.severity] - SEVERITY_ORDER[a.severity];
      if (sevDiff !== 0) return sevDiff;
      const tsA = parseEpochMs(a.timestamp);
      const tsB = parseEpochMs(b.timestamp);
      if (tsA !== null && tsB !== null && tsA !== tsB) return tsB - tsA;
      return a.alert_id.localeCompare(b.alert_id);
    });

    return sorted;
  }, [alerts, liveOnly, query, realOnly, severityFilter, sortMode]);

  useEffect(() => {
    setFocusIdx(0);
  }, [query, severityFilter, liveOnly, realOnly, sortMode]);

  async function handleQuickStatus(
    e: React.MouseEvent,
    alert: AlertInput,
    targetStatus: ReviewStatus
  ) {
    e.stopPropagation();
    if (busyAlertId) return;
    setBusyAlertId(alert.alert_id);
    try {
      const updated = await updateAlertReview(alert.alert_id, {
        review_status: targetStatus,
      });
      onAlertReviewUpdated?.(
        alert.alert_id,
        updated.review_status,
        updated.analyst_feedback,
        updated.reviewed_at
      );
      toast.success(
        targetStatus === "open"
          ? `Reopened ${alert.alert_id} to Active Queue`
          : `Moved ${alert.alert_id} to History`
      );
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "Failed to update alert status");
    } finally {
      setBusyAlertId(null);
    }
  }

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

      {/* Active Queue Header + Quick Link to History Tab */}
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex items-center gap-2">
          <span className="inline-flex items-center gap-1.5 rounded-[2px] border border-zinc-800 bg-[#0f1115] px-2.5 py-1 font-mono text-[11px] text-zinc-100">
            <Layers className="h-3 w-3 text-indigo-400" />
            Active Queue ({kpis.activeCount})
          </span>
          {onOpenHistoryTab && (
            <button
              type="button"
              onClick={onOpenHistoryTab}
              className="inline-flex items-center gap-1.5 rounded-[2px] border border-zinc-800 bg-[#09090b] px-2.5 py-1 font-mono text-[11px] text-zinc-400 transition-colors hover:border-emerald-500/40 hover:text-emerald-300"
            >
              <History className="h-3 w-3 text-emerald-400" />
              History ({kpis.historyCount})
              <ArrowRight className="h-3 w-3" />
            </button>
          )}
        </div>

        <span className="font-mono text-[10px] tabular-nums text-zinc-500">
          Showing {filteredAlerts.length} open alert(s)
          {realOnly && " • External IOCs only (SAB & DEMO hidden)"}
        </span>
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
            title="External IOC feeds • Static SAB benchmark & demo rows excluded from default view"
            onClick={() => {
              setRealOnly((v) => !v);
              setLiveOnly(false);
            }}
            className={cn(
              "ml-1 inline-flex h-7 items-center gap-1.5 rounded-[2px] border px-2.5 font-mono text-[11px] uppercase transition-colors duration-150",
              realOnly
                ? "border-emerald-500/45 bg-emerald-500/15 text-emerald-200"
                : "border-zinc-800 bg-[#09090b] text-zinc-400 hover:text-zinc-200"
            )}
          >
            <span
              className={cn(
                "h-1.5 w-1.5 rounded-full",
                realOnly ? "bg-emerald-400" : "bg-zinc-600"
              )}
            />
            Real Only
          </button>

          <button
            type="button"
            onClick={() => {
              setLiveOnly((v) => !v);
              setRealOnly(false);
            }}
            className={cn(
              "inline-flex h-7 items-center gap-1.5 rounded-[2px] border px-2.5 font-mono text-[11px] uppercase transition-colors duration-150",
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

          <span className="ml-1 rounded-[2px] border border-zinc-800 bg-[#09090b] px-2 py-1 font-mono text-[10px] tabular-nums text-zinc-400">
            REAL: {kpis.realCount}
            {kpis.phishCount > 0 ? ` | PHISH: ${kpis.phishCount}` : ""} | DEMO: {kpis.demoCount} | BENCH: {kpis.benchCount}
          </span>

          <select
            aria-label="Sort alerts"
            value={sortMode}
            onChange={(e) => setSortMode(e.target.value as SortMode)}
            className="ml-1 h-7 rounded-[2px] border border-zinc-800 bg-[#09090b] px-2 font-mono text-[11px] text-zinc-300 focus:border-indigo-500/60 focus:outline-none"
          >
            <option value="time_desc">Time ↓ (Newest)</option>
            <option value="time_asc">Time ↑ (Oldest)</option>
            <option value="name_asc">Name A–Z</option>
            <option value="name_desc">Name Z–A</option>
            <option value="severity">Severity</option>
          </select>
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
                  <th className="py-2 pl-3 pr-2">
                    <button
                      type="button"
                      onClick={() =>
                        setSortMode((m) => (m === "time_desc" ? "time_asc" : "time_desc"))
                      }
                      className="inline-flex items-center gap-1 uppercase hover:text-zinc-200"
                    >
                      Time
                      {sortMode === "time_desc" && <ArrowDown className="h-2.5 w-2.5 text-indigo-400" />}
                      {sortMode === "time_asc" && <ArrowUp className="h-2.5 w-2.5 text-indigo-400" />}
                    </button>
                  </th>
                  <th className="px-2.5 py-2">Alert ID</th>
                  <th className="px-2.5 py-2">
                    <button
                      type="button"
                      onClick={() =>
                        setSortMode((m) => (m === "name_asc" ? "name_desc" : "name_asc"))
                      }
                      className="inline-flex items-center gap-1 uppercase hover:text-zinc-200"
                    >
                      Detection / MITRE
                      {sortMode === "name_asc" && <ArrowUp className="h-2.5 w-2.5 text-indigo-400" />}
                      {sortMode === "name_desc" && <ArrowDown className="h-2.5 w-2.5 text-indigo-400" />}
                    </button>
                  </th>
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
                  const arrivalTime = formatLocalCompactTime(alert.timestamp);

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
                      <td
                        className="whitespace-nowrap py-1.5 pl-2.5 pr-2 font-mono text-[11px] tabular-nums text-zinc-400"
                        title={arrivalTime.tooltip}
                      >
                        {arrivalTime.label}
                      </td>

                      <td className="whitespace-nowrap px-2.5 py-1.5 font-mono text-[11px] tabular-nums text-zinc-200">
                        <div className="flex items-center gap-1.5">
                          <span>{alert.alert_id}</span>
                          {alert.is_demo ? (
                            <span className="rounded-[2px] border border-indigo-500/40 bg-indigo-500/15 px-1.5 py-0.5 text-[9px] font-semibold uppercase text-indigo-300">
                              DEMO
                            </span>
                          ) : alert.source.toUpperCase() === "PHISHING-ANALYSER" ? (
                            <span className="rounded-[2px] border border-amber-500/40 bg-amber-500/15 px-1.5 py-0.5 text-[9px] font-semibold uppercase text-amber-300">
                              PHISH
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
                        {(() => {
                          const isPassiveFeed =
                            alert.source.toUpperCase() === "THREAT-FEED" ||
                            String(alert.raw_payload?.proto || "").toLowerCase() === "threat-feed";
                          const prov = alert.provenance;
                          const rawScore =
                            typeof prov?.raw_intel_json?.abuseConfidenceScore === "number"
                              ? prov.raw_intel_json.abuseConfidenceScore
                              : typeof alert.raw_payload?.confidence === "number"
                                ? alert.raw_payload.confidence
                                : null;
                          const feedName =
                            prov?.intel_feed_name ||
                            (typeof alert.raw_payload?.host === "string" &&
                            alert.raw_payload.host.trim()
                              ? alert.raw_payload.host.trim()
                              : null);
                          const ispOrDomain = prov?.isp || prov?.domain || null;
                          const subParts: string[] = [];
                          if (rawScore !== null) subParts.push(`Score ${rawScore}`);
                          if (
                            prov?.total_reports !== null &&
                            prov?.total_reports !== undefined
                          ) {
                            subParts.push(`${prov.total_reports} reports`);
                          }
                          if (ispOrDomain) subParts.push(ispOrDomain);
                          if (feedName) subParts.push(feedName);
                          const subLabel = isPassiveFeed ? subParts.join(" · ") : "";

                          return (
                            <div className="min-w-0">
                              <div className="flex items-center gap-2">
                                <span className="truncate font-medium text-zinc-100">
                                  {alert.display_title || alert.title}
                                </span>
                                {alert.mitre_techniques &&
                                  alert.mitre_techniques.length > 0 && (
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
                              {subLabel && (
                                <div
                                  className="mt-0.5 truncate font-mono text-[10px] tabular-nums text-zinc-400"
                                  title={subLabel}
                                >
                                  {subLabel}
                                </div>
                              )}
                            </div>
                          );
                        })()}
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
                        <div className="flex items-center gap-1.5">
                          <span>{sip}</span>
                          {alert.country_code && !alert.is_demo && (
                            <span className="rounded-[2px] border border-zinc-800 bg-[#09090b] px-1 py-0.5 text-[9px] text-indigo-300">
                              {alert.country_code}
                            </span>
                          )}
                        </div>
                      </td>

                      <td className="whitespace-nowrap px-2.5 py-1.5 font-mono text-[11px] text-zinc-500">
                        {alert.source}
                      </td>

                      <td className="whitespace-nowrap py-1.5 pl-2 pr-3 text-right">
                        <div className="inline-flex items-center justify-end gap-1.5">
                          <button
                            type="button"
                            disabled={busyAlertId === alert.alert_id}
                            title="Mark investigated & move to History"
                            onClick={(e) =>
                              void handleQuickStatus(e, alert, "investigated")
                            }
                            className="inline-flex h-6 items-center gap-1 whitespace-nowrap rounded-[2px] border border-zinc-800 bg-[#09090b] px-2 font-mono text-[10px] text-zinc-400 transition-colors duration-100 hover:border-emerald-500/40 hover:bg-emerald-500/10 hover:text-emerald-300 disabled:opacity-50"
                          >
                            <Check className="h-3 w-3" />
                            Done
                          </button>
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
                        </div>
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
