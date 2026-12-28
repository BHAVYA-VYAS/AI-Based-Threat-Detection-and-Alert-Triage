"use client";

import { useEffect, useState } from "react";
import {
  AlertCircle,
  CheckCircle2,
  ChevronDown,
  ChevronUp,
  Loader2,
  Square,
  Trash2,
  X,
} from "lucide-react";
import { toast } from "sonner";

import {
  fetchDemoStatus,
  resetDemoData,
  stopDemoRun,
  type DemoStatusResponse,
} from "@/lib/api";
import { cn } from "@/lib/utils";

interface DemoProgressDockProps {
  status: DemoStatusResponse | null;
  onStatusChange: (status: DemoStatusResponse) => void;
  onStepCompleted: () => void;
  onViewIncident: () => void;
  onOpenAlertById: (alertId: string) => void;
  onDemoCleared: () => void;
}

export function DemoProgressDock({
  status,
  onStatusChange,
  onStepCompleted,
  onViewIncident,
  onOpenAlertById,
  onDemoCleared,
}: DemoProgressDockProps) {
  const [expanded, setExpanded] = useState(false);
  const [dismissedRunId, setDismissedRunId] = useState<string | null>(null);
  const [stopping, setStopping] = useState(false);

  const isRunning = status?.status === "running";

  useEffect(() => {
    if (!isRunning) return;
    const timer = setInterval(() => {
      fetchDemoStatus()
        .then((next) => {
          onStatusChange(next);
          onStepCompleted();
        })
        .catch(() => {});
    }, 1500);
    return () => clearInterval(timer);
  }, [isRunning, onStatusChange, onStepCompleted]);

  if (!status || status.status === "idle" || status.run_id === dismissedRunId) {
    return null;
  }

  const pct =
    status.total_steps > 0
      ? Math.round((status.current_step / status.total_steps) * 100)
      : 0;

  const lastCompletedAlertId = [...status.steps]
    .reverse()
    .find((s) => s.alert_id)?.alert_id;

  async function handleStop() {
    setStopping(true);
    try {
      const next = await stopDemoRun();
      onStatusChange(next);
      toast.info("Stopping demo after current step...");
    } catch {
      // Ignore
    } finally {
      setStopping(false);
    }
  }

  async function handleClear() {
    try {
      const res = await resetDemoData();
      toast.success(`Cleared ${res.removed_alerts} demo alert(s)`);
      onDemoCleared();
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "Failed to clear demo data");
    }
  }

  return (
    <div className="border-b border-zinc-800 bg-[#0f1115] px-4 py-2">
      <div className="mx-auto flex max-w-[1440px] flex-wrap items-center justify-between gap-3">
        {/* Left: Status + Scenario + Mode */}
        <div className="flex min-w-0 items-center gap-2.5 text-xs">
          {isRunning ? (
            <Loader2 className="h-3.5 w-3.5 shrink-0 animate-spin text-indigo-400" />
          ) : (
            <CheckCircle2 className="h-3.5 w-3.5 shrink-0 text-emerald-400" />
          )}
          <span className="truncate font-mono font-semibold uppercase tracking-tight text-zinc-100">
            DEMO: {status.scenario_id?.replace(/_/g, " ")}
          </span>
          <span
            className={cn(
              "rounded-[2px] border px-1.5 py-0.5 font-mono text-[10px] uppercase",
              status.notify_discord
                ? "border-rose-500/40 bg-rose-500/10 text-rose-300"
                : "border-zinc-700 bg-[#14171d] text-zinc-400"
            )}
          >
            {status.notify_discord ? "LIVE DISCORD" : "DRY RUN"}
          </span>
          <span className="font-mono text-[11px] tabular-nums text-zinc-400">
            Step {status.current_step}/{status.total_steps} ({pct}%)
          </span>
        </div>

        {/* Center: Thin inline progress bar */}
        <div className="hidden h-1 w-48 overflow-hidden rounded-[2px] bg-zinc-800 xl:block">
          <div
            className="h-full bg-indigo-500 transition-all duration-300"
            style={{ width: `${pct}%` }}
          />
        </div>

        {/* Right: Actions + Collapse/Expand */}
        <div className="flex flex-wrap items-center gap-1.5 text-[11px]">
          {isRunning ? (
            <button
              type="button"
              disabled={stopping}
              onClick={() => void handleStop()}
              className="inline-flex h-6 items-center gap-1 rounded-[2px] border border-rose-500/40 bg-rose-500/15 px-2 font-mono font-medium text-rose-200 hover:bg-rose-500/25"
            >
              <Square className="h-2.5 w-2.5 fill-current" />
              {stopping ? "Stopping" : "Stop"}
            </button>
          ) : (
            <>
              {status.primary_incident_id && (
                <button
                  type="button"
                  onClick={onViewIncident}
                  className="h-6 rounded-[2px] border border-indigo-500/40 bg-indigo-500/15 px-2 font-mono font-medium text-indigo-200 hover:bg-indigo-500/25"
                >
                  View {status.primary_incident_id}
                </button>
              )}
              {lastCompletedAlertId && (
                <button
                  type="button"
                  onClick={() => onOpenAlertById(lastCompletedAlertId)}
                  className="h-6 rounded-[2px] border border-zinc-700 bg-[#14171d] px-2 font-mono text-zinc-200 hover:border-zinc-500"
                >
                  Open {lastCompletedAlertId}
                </button>
              )}
              <button
                type="button"
                onClick={() => void handleClear()}
                className="inline-flex h-6 items-center gap-1 rounded-[2px] border border-zinc-700 bg-[#14171d] px-2 font-mono text-zinc-300 hover:border-rose-500/40 hover:text-rose-300"
              >
                <Trash2 className="h-3 w-3" />
                Clear Demo Data
              </button>
            </>
          )}

          <button
            type="button"
            onClick={() => setExpanded((v) => !v)}
            className="inline-flex h-6 items-center gap-1 rounded-[2px] border border-zinc-800 bg-[#09090b] px-2 font-mono text-[10px] text-zinc-400 hover:text-zinc-200"
          >
            {expanded ? (
              <>
                Steps <ChevronUp className="h-3 w-3" />
              </>
            ) : (
              <>
                Steps <ChevronDown className="h-3 w-3" />
              </>
            )}
          </button>

          {!isRunning && (
            <button
              type="button"
              onClick={() => setDismissedRunId(status.run_id)}
              className="inline-flex h-6 w-6 items-center justify-center rounded-[2px] text-zinc-500 hover:bg-zinc-800 hover:text-zinc-200"
              title="Dismiss"
            >
              <X className="h-3.5 w-3.5" />
            </button>
          )}
        </div>
      </div>

      {/* Collapsible compact step checklist drawer */}
      {expanded && (
        <div className="mx-auto mt-2 grid max-w-[1440px] gap-1.5 border-t border-zinc-800/80 pt-2 sm:grid-cols-2 lg:grid-cols-4">
          {status.steps.map((st) => (
            <div
              key={st.index}
              className="flex items-center justify-between gap-2 rounded-[2px] border border-zinc-800 bg-[#09090b] px-2.5 py-1 text-[11px]"
            >
              <div className="flex min-w-0 items-center gap-1.5">
                {st.status === "running" ? (
                  <Loader2 className="h-3 w-3 shrink-0 animate-spin text-indigo-400" />
                ) : st.status === "completed" ? (
                  <CheckCircle2 className="h-3 w-3 shrink-0 text-emerald-400" />
                ) : st.status === "error" ? (
                  <AlertCircle className="h-3 w-3 shrink-0 text-rose-400" />
                ) : (
                  <span className="h-1.5 w-1.5 shrink-0 rounded-full bg-zinc-600" />
                )}
                <span className="truncate text-zinc-200">{st.label}</span>
              </div>
              <div className="flex shrink-0 items-center gap-1 font-mono text-[10px] tabular-nums">
                {st.verdict && (
                  <span className="text-zinc-400">{st.verdict.replace(/_/g, " ")}</span>
                )}
                {st.latency_ms !== null && (
                  <span className="text-zinc-500">{st.latency_ms.toFixed(0)}ms</span>
                )}
              </div>
            </div>
          ))}
        </div>
      )}
    </div>
  );
}
