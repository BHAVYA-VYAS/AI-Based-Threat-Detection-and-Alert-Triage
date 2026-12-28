"use client";

import { useMemo, useState } from "react";
import {
  AlertTriangle,
  ArrowRight,
  CheckCircle2,
  History,
  RefreshCw,
  RotateCcw,
  Search,
  ShieldAlert,
  ShieldCheck,
} from "lucide-react";
import { toast } from "sonner";

import {
  reinvestigateAlert,
  updateAlertReview,
  type AlertInput,
  type AnalystFeedback,
  type ReviewStatus,
} from "@/lib/api";
import { cn } from "@/lib/utils";

interface HistoryTabProps {
  alerts: AlertInput[];
  loading: boolean;
  onViewArchived: (alert: AlertInput) => void;
  onReinvestigate: (alert: AlertInput, archivedRunNumber: number) => void;
  onAlertReviewUpdated: (
    alertId: string,
    review_status: ReviewStatus,
    analyst_feedback: AnalystFeedback | null,
    reviewed_at: string | null
  ) => void;
}

type SourceFilter = "all" | "real" | "live" | "demo" | "bench";
type OutcomeFilter = "all" | "tp" | "fp" | "escalated" | "benign";
type HistorySort = "investigated_desc" | "investigated_asc" | "arrived_desc" | "name_asc";

const HISTORY_STATUSES = new Set<string>([
  "investigated",
  "resolved",
  "false_positive",
  "contained",
]);

function parseEpochMs(ts?: string | null): number | null {
  if (!ts) return null;
  const ms = Date.parse(ts);
  return Number.isNaN(ms) ? null : ms;
}

function formatCompactTime(ts?: string | null): { label: string; tooltip: string } {
  const ms = parseEpochMs(ts);
  if (ms === null || !ts) {
    return { label: "—", tooltip: "No timestamp" };
  }
  const d = new Date(ms);
  const datePart = d.toLocaleDateString(undefined, { day: "2-digit", month: "short" });
  const timePart = d.toLocaleTimeString(undefined, {
    hour: "2-digit",
    minute: "2-digit",
    second: "2-digit",
    hour12: false,
  });
  return { label: `${datePart}, ${timePart}`, tooltip: ts };
}

function classifyOutcome(alert: AlertInput): {
  key: "tp" | "fp" | "escalated" | "benign";
  label: string;
  badgeClass: string;
} {
  const status = alert.review_status || "investigated";
  const fb = alert.analyst_feedback;
  if (fb === "overridden_fp" || status === "false_positive") {
    return {
      key: "fp",
      label: status === "false_positive" ? "FALSE POSITIVE" : "FP OVERRIDE",
      badgeClass: "border-emerald-500/35 bg-emerald-500/10 text-emerald-300",
    };
  }
  if (fb === "confirmed_tp" || status === "resolved" || status === "contained") {
    return {
      key: "tp",
      label: status === "contained" ? "CONTAINED (TP)" : "TRUE POSITIVE",
      badgeClass: "border-rose-500/35 bg-rose-500/10 text-rose-300",
    };
  }
  return {
    key: "escalated",
    label: "INVESTIGATED",
    badgeClass: "border-amber-500/35 bg-amber-500/10 text-amber-300",
  };
}

export function HistoryTab({
  alerts,
  loading,
  onViewArchived,
  onReinvestigate,
  onAlertReviewUpdated,
}: HistoryTabProps) {
  const [query, setQuery] = useState("");
  const [sourceFilter, setSourceFilter] = useState<SourceFilter>("all");
  const [outcomeFilter, setOutcomeFilter] = useState<OutcomeFilter>("all");
  const [sortMode, setSortMode] = useState<HistorySort>("investigated_desc");
  const [busyId, setBusyId] = useState<string | null>(null);

  const historyAlerts = useMemo(
    () => alerts.filter((a) => HISTORY_STATUSES.has(a.review_status || "open")),
    [alerts]
  );

  const kpis = useMemo(() => {
    let tp = 0;
    let fpBenign = 0;
    let escalated = 0;
    for (const a of historyAlerts) {
      const o = classifyOutcome(a).key;
      if (o === "tp") tp += 1;
      else if (o === "fp" || o === "benign") fpBenign += 1;
      else escalated += 1;
    }
    return {
      total: historyAlerts.length,
      tp,
      fpBenign,
      escalated,
    };
  }, [historyAlerts]);

  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase();
    const list = historyAlerts.filter((alert) => {
      if (sourceFilter === "real" && (!alert.is_live || alert.is_demo)) return false;
      if (sourceFilter === "live" && !alert.is_live) return false;
      if (sourceFilter === "demo" && !alert.is_demo) return false;
      if (sourceFilter === "bench" && (alert.is_live || alert.is_demo)) return false;

      if (outcomeFilter !== "all") {
        const key = classifyOutcome(alert).key;
        if (outcomeFilter === "benign" && key !== "fp" && key !== "benign") return false;
        if (outcomeFilter !== "benign" && key !== outcomeFilter) return false;
      }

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

    return [...list].sort((a, b) => {
      if (sortMode === "investigated_desc" || sortMode === "investigated_asc") {
        const tsA = parseEpochMs(a.reviewed_at) ?? parseEpochMs(a.timestamp);
        const tsB = parseEpochMs(b.reviewed_at) ?? parseEpochMs(b.timestamp);
        if (tsA === null && tsB === null) return a.alert_id.localeCompare(b.alert_id);
        if (tsA === null) return 1;
        if (tsB === null) return -1;
        const diff = sortMode === "investigated_desc" ? tsB - tsA : tsA - tsB;
        return diff !== 0 ? diff : a.alert_id.localeCompare(b.alert_id);
      }
      if (sortMode === "arrived_desc") {
        const tsA = parseEpochMs(a.timestamp);
        const tsB = parseEpochMs(b.timestamp);
        if (tsA === null && tsB === null) return a.alert_id.localeCompare(b.alert_id);
        if (tsA === null) return 1;
        if (tsB === null) return -1;
        return tsB - tsA || a.alert_id.localeCompare(b.alert_id);
      }
      const nameA = (a.display_title || a.title).toLowerCase();
      const nameB = (b.display_title || b.title).toLowerCase();
      return nameA.localeCompare(nameB) || a.alert_id.localeCompare(b.alert_id);
    });
  }, [historyAlerts, outcomeFilter, query, sortMode, sourceFilter]);

  async function handleReopen(e: React.MouseEvent, alert: AlertInput) {
    e.stopPropagation();
    if (busyId) return;
    setBusyId(alert.alert_id);
    try {
      const updated = await updateAlertReview(alert.alert_id, { review_status: "open" });
      onAlertReviewUpdated(
        alert.alert_id,
        updated.review_status,
        updated.analyst_feedback,
        updated.reviewed_at
      );
      toast.success(`Reopened ${alert.alert_id} to Active Queue`);
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "Failed to reopen alert");
    } finally {
      setBusyId(null);
    }
  }

  async function handleReinvestigateClick(e: React.MouseEvent, alert: AlertInput) {
    e.stopPropagation();
    if (busyId) return;
    setBusyId(alert.alert_id);
    try {
      const res = await reinvestigateAlert(alert.alert_id);
      onAlertReviewUpdated(alert.alert_id, res.review_status, null, res.reviewed_at);
      onReinvestigate(
        {
          ...alert,
          review_status: res.review_status,
          analyst_feedback: null,
          reviewed_at: res.reviewed_at,
          investigation_run_count: res.archived_snapshot_count,
        },
        res.latest_run_number
      );
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "Failed to archive & reopen alert");
    } finally {
      setBusyId(null);
    }
  }

  return (
    <section className="space-y-3">
      {/* KPI Strip */}
      <div className="grid gap-2.5 sm:grid-cols-2 xl:grid-cols-4">
        <div className="rounded-[3px] border border-zinc-800 bg-[#0f1115] px-3.5 py-2.5">
          <div className="flex items-center justify-between font-mono text-[10px] uppercase tracking-wider text-zinc-500">
            <span>Investigated Total</span>
            <History className="h-3.5 w-3.5 text-indigo-400" />
          </div>
          <div className="mt-1.5 font-mono text-xl font-semibold tabular-nums text-zinc-100">
            {loading ? "—" : kpis.total}
          </div>
        </div>

        <div className="rounded-[3px] border border-zinc-800 bg-[#0f1115] px-3.5 py-2.5">
          <div className="flex items-center justify-between font-mono text-[10px] uppercase tracking-wider text-zinc-500">
            <span>True Positives</span>
            <ShieldAlert className="h-3.5 w-3.5 text-rose-400" />
          </div>
          <div className="mt-1.5 font-mono text-xl font-semibold tabular-nums text-rose-300">
            {loading ? "—" : kpis.tp}
          </div>
        </div>

        <div className="rounded-[3px] border border-zinc-800 bg-[#0f1115] px-3.5 py-2.5">
          <div className="flex items-center justify-between font-mono text-[10px] uppercase tracking-wider text-zinc-500">
            <span>False Positives / Benign</span>
            <ShieldCheck className="h-3.5 w-3.5 text-emerald-400" />
          </div>
          <div className="mt-1.5 font-mono text-xl font-semibold tabular-nums text-emerald-300">
            {loading ? "—" : kpis.fpBenign}
          </div>
        </div>

        <div className="rounded-[3px] border border-zinc-800 bg-[#0f1115] px-3.5 py-2.5">
          <div className="flex items-center justify-between font-mono text-[10px] uppercase tracking-wider text-zinc-500">
            <span>Escalated / Reviewed</span>
            <CheckCircle2 className="h-3.5 w-3.5 text-amber-400" />
          </div>
          <div className="mt-1.5 font-mono text-xl font-semibold tabular-nums text-amber-300">
            {loading ? "—" : kpis.escalated}
          </div>
        </div>
      </div>

      {/* Filter & Search Toolbar */}
      <div className="flex flex-wrap items-center justify-between gap-2 rounded-[3px] border border-zinc-800 bg-[#0f1115] p-2">
        <div className="relative min-w-[220px] flex-1">
          <Search className="pointer-events-none absolute left-2.5 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-zinc-500" />
          <input
            type="text"
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            placeholder="Search History by Alert ID, title, or source IP..."
            className="h-7 w-full rounded-[2px] border border-zinc-800 bg-[#09090b] pl-8 pr-3 font-mono text-xs text-zinc-100 placeholder:text-zinc-600 focus:border-indigo-500/60 focus:outline-none"
          />
        </div>

        <div className="flex flex-wrap items-center gap-1">
          {(["all", "real", "live", "demo", "bench"] as SourceFilter[]).map((src) => (
            <button
              key={src}
              type="button"
              onClick={() => setSourceFilter(src)}
              className={cn(
                "h-7 rounded-[2px] border px-2 font-mono text-[10px] uppercase transition-colors",
                sourceFilter === src
                  ? "border-indigo-500/50 bg-indigo-500/15 text-indigo-200"
                  : "border-zinc-800 bg-[#09090b] text-zinc-400 hover:text-zinc-200"
              )}
            >
              {src === "real" ? "Real Only" : src}
            </button>
          ))}

          <select
            aria-label="Outcome filter"
            value={outcomeFilter}
            onChange={(e) => setOutcomeFilter(e.target.value as OutcomeFilter)}
            className="ml-1 h-7 rounded-[2px] border border-zinc-800 bg-[#09090b] px-2 font-mono text-[11px] text-zinc-300 focus:border-indigo-500/60 focus:outline-none"
          >
            <option value="all">Outcome: ALL</option>
            <option value="tp">TP</option>
            <option value="fp">FP</option>
            <option value="escalated">Escalated</option>
            <option value="benign">Benign</option>
          </select>

          <select
            aria-label="Sort history"
            value={sortMode}
            onChange={(e) => setSortMode(e.target.value as HistorySort)}
            className="h-7 rounded-[2px] border border-zinc-800 bg-[#09090b] px-2 font-mono text-[11px] text-zinc-300 focus:border-indigo-500/60 focus:outline-none"
          >
            <option value="investigated_desc">Investigated ↓</option>
            <option value="investigated_asc">Investigated ↑</option>
            <option value="arrived_desc">Arrived ↓</option>
            <option value="name_asc">Name A–Z</option>
          </select>
        </div>
      </div>

      {/* History Table */}
      <div className="overflow-hidden rounded-[3px] border border-zinc-800 bg-[#0f1115]">
        {filtered.length === 0 ? (
          <div className="flex flex-col items-center justify-center gap-1.5 py-10 text-center">
            <AlertTriangle className="h-5 w-5 text-zinc-500" />
            <p className="text-xs font-medium text-zinc-200">
              No archived investigations match these filters
            </p>
            <p className="font-mono text-[11px] text-zinc-500">
              Mark alerts as Investigated from Alert Queue or Investigation View to archive them here.
            </p>
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="border-b border-zinc-800 bg-[#14171d] font-mono text-[10px] uppercase tracking-wider text-zinc-400">
                <tr>
                  <th className="py-2 pl-3 pr-2">Alert ID</th>
                  <th className="px-2.5 py-2">Detection / MITRE</th>
                  <th className="px-2.5 py-2">Outcome</th>
                  <th className="px-2.5 py-2">Source IP</th>
                  <th className="px-2.5 py-2">Arrived</th>
                  <th className="px-2.5 py-2">Investigated At</th>
                  <th className="px-2.5 py-2">Runs</th>
                  <th className="py-2 pl-2 pr-3 text-right">Actions</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-zinc-800/70">
                {filtered.map((alert) => {
                  const outcome = classifyOutcome(alert);
                  const sip = String(
                    alert.raw_payload.sip || alert.raw_payload.src_ip || "—"
                  );
                  const arrived = formatCompactTime(alert.timestamp);
                  const investigated = formatCompactTime(alert.reviewed_at);
                  const runCount = Math.max(alert.investigation_run_count ?? 0, 1);

                  return (
                    <tr
                      key={alert.alert_id}
                      onClick={() => onViewArchived(alert)}
                      className="group cursor-pointer transition-colors duration-100 hover:bg-[#14171d]"
                    >
                      <td className="whitespace-nowrap py-1.5 pl-3 pr-2 font-mono text-[11px] tabular-nums text-zinc-200">
                        <div className="flex items-center gap-1.5">
                          <span>{alert.alert_id}</span>
                          {alert.is_demo ? (
                            <span className="rounded-[2px] border border-indigo-500/40 bg-indigo-500/15 px-1.5 py-0.5 text-[9px] font-semibold uppercase text-indigo-300">
                              DEMO
                            </span>
                          ) : alert.is_live ? (
                            <span className="rounded-[2px] border border-rose-500/40 bg-rose-500/15 px-1.5 py-0.5 text-[9px] font-semibold uppercase text-rose-300">
                              LIVE
                            </span>
                          ) : (
                            <span className="rounded-[2px] border border-zinc-800 bg-[#09090b] px-1.5 py-0.5 text-[9px] uppercase text-zinc-500">
                              BENCH
                            </span>
                          )}
                        </div>
                      </td>

                      <td className="max-w-sm px-2.5 py-1.5">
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
                            outcome.badgeClass
                          )}
                        >
                          {outcome.label}
                        </span>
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

                      <td
                        className="whitespace-nowrap px-2.5 py-1.5 font-mono text-[11px] tabular-nums text-zinc-400"
                        title={arrived.tooltip}
                      >
                        {arrived.label}
                      </td>

                      <td
                        className="whitespace-nowrap px-2.5 py-1.5 font-mono text-[11px] tabular-nums text-zinc-300"
                        title={investigated.tooltip}
                      >
                        {investigated.label}
                      </td>

                      <td className="whitespace-nowrap px-2.5 py-1.5 font-mono text-[11px] tabular-nums">
                        <span className="rounded-[2px] border border-zinc-800 bg-[#09090b] px-1.5 py-0.5 text-zinc-300">
                          #{runCount}
                        </span>
                      </td>

                      <td className="whitespace-nowrap py-1.5 pl-2 pr-3 text-right">
                        <div className="inline-flex items-center justify-end gap-1.5">
                          <button
                            type="button"
                            disabled={busyId === alert.alert_id}
                            onClick={(e) => void handleReinvestigateClick(e, alert)}
                            title="Archive current snapshot and reopen in Investigation View for fresh triage"
                            className="inline-flex h-6 items-center gap-1 whitespace-nowrap rounded-[2px] border border-indigo-500/35 bg-indigo-500/10 px-2 font-mono text-[10px] font-medium text-indigo-200 transition-colors hover:bg-indigo-500/20 disabled:opacity-50"
                          >
                            <RefreshCw className="h-3 w-3" />
                            Re-investigate
                          </button>
                          <button
                            type="button"
                            disabled={busyId === alert.alert_id}
                            onClick={(e) => void handleReopen(e, alert)}
                            title="Reopen alert to Active Queue without switching tabs"
                            className="inline-flex h-6 items-center gap-1 whitespace-nowrap rounded-[2px] border border-zinc-800 bg-[#09090b] px-2 font-mono text-[10px] text-zinc-300 transition-colors hover:border-amber-500/40 hover:bg-amber-500/10 hover:text-amber-200 disabled:opacity-50"
                          >
                            <RotateCcw className="h-3 w-3" />
                            Reopen
                          </button>
                          <button
                            type="button"
                            onClick={(e) => {
                              e.stopPropagation();
                              onViewArchived(alert);
                            }}
                            className="inline-flex h-6 items-center gap-1 whitespace-nowrap rounded-[2px] border border-zinc-700 bg-[#09090b] px-2 font-mono text-[11px] font-medium text-zinc-200 transition-colors hover:border-zinc-500"
                          >
                            View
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

