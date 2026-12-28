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
  const [collapsed, setCollapsed] = useState(false);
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
    <div className="fixed bottom-4 right-4 z-40 w-[360px] max-w-[calc(100vw-2rem)] overflow-hidden rounded-xl border border-white/[0.14] bg-[#0F0F12] shadow-2xl">
      <div className="flex items-center justify-between gap-2 border-b border-white/[0.08] bg-[#0B0B0D] px-3.5 py-2.5">
        <div className="flex min-w-0 items-center gap-2">
          {isRunning ? (
            <Loader2 className="h-3.5 w-3.5 shrink-0 animate-spin text-indigo-400" />
          ) : (
            <CheckCircle2 className="h-3.5 w-3.5 shrink-0 text-emerald-400" />
          )}
          <span className="truncate text-xs font-semibold text-[#F4F4F5]">
            Demo: {status.scenario_id?.replace(/_/g, " ")}
          </span>
          <span
            className={cn(
              "rounded border px-1.5 py-0.5 font-mono text-[9px] uppercase",
              status.notify_discord
                ? "border-rose-500/35 bg-rose-500/15 text-rose-300"
                : "border-white/[0.1] bg-[#0F0F12] text-[#A1A1AA]"
            )}
          >
            {status.notify_discord ? "Live Discord" : "Dry Run"}
          </span>
        </div>

        <div className="flex items-center gap-1">
          <button
            type="button"
            onClick={() => setCollapsed((v) => !v)}
            className="rounded p-1 text-[#71717A] hover:text-[#F4F4F5]"
          >
            {collapsed ? (
              <ChevronUp className="h-3.5 w-3.5" />
            ) : (
              <ChevronDown className="h-3.5 w-3.5" />
            )}
          </button>
          {!isRunning && (
            <button
              type="button"
              onClick={() => setDismissedRunId(status.run_id)}
              className="rounded p-1 text-[#71717A] hover:text-[#F4F4F5]"
            >
              <X className="h-3.5 w-3.5" />
            </button>
          )}
        </div>
      </div>

      {/* Progress Bar */}
      <div className="px-3.5 pt-2.5">
        <div className="flex justify-between font-mono text-[10px] text-[#A1A1AA]">
          <span>
            Step {status.current_step} / {status.total_steps}
          </span>
          <span>{pct}%</span>
        </div>
        <div className="mt-1 h-1.5 w-full overflow-hidden rounded-full bg-white/[0.06]">
          <div
            className="h-full rounded-full bg-indigo-500 transition-all duration-300"
            style={{ width: `${pct}%` }}
          />
        </div>
      </div>

      {!collapsed && (
        <div className="space-y-2.5 p-3.5">
          <div className="max-h-44 space-y-1.5 overflow-y-auto pr-1 text-[11px]">
            {status.steps.map((st) => (
              <div
                key={st.index}
                className="flex items-center justify-between gap-2 rounded-lg border border-white/[0.06] bg-[#0B0B0D] px-2.5 py-1.5"
              >
                <div className="flex min-w-0 items-center gap-1.5">
                  {st.status === "running" ? (
                    <Loader2 className="h-3 w-3 shrink-0 animate-spin text-indigo-400" />
                  ) : st.status === "completed" ? (
                    <CheckCircle2 className="h-3 w-3 shrink-0 text-emerald-400" />
                  ) : st.status === "error" ? (
                    <AlertCircle className="h-3 w-3 shrink-0 text-rose-400" />
                  ) : (
                    <span className="h-2 w-2 shrink-0 rounded-full bg-white/20" />
                  )}
                  <span className="truncate text-[#F4F4F5]">{st.label}</span>
                </div>
                <div className="flex shrink-0 items-center gap-1.5 font-mono text-[10px]">
                  {st.verdict && (
                    <span className="rounded bg-white/[0.06] px-1.5 py-0.5 uppercase text-[#A1A1AA]">
                      {st.verdict.replace(/_/g, " ")}
                    </span>
                  )}
                  {st.latency_ms !== null && (
                    <span className="text-[#71717A]">{st.latency_ms.toFixed(0)}ms</span>
                  )}
                </div>
              </div>
            ))}
          </div>

          {isRunning ? (
            <button
              type="button"
              disabled={stopping}
              onClick={() => void handleStop()}
              className="flex w-full items-center justify-center gap-1.5 rounded-lg border border-rose-500/40 bg-rose-500/15 py-1.5 text-xs font-medium text-rose-200 hover:bg-rose-500/25"
            >
              <Square className="h-3 w-3 fill-current" />
              {stopping ? "Stopping..." : "Stop Demo"}
            </button>
          ) : (
            <div className="flex flex-wrap items-center gap-1.5 pt-1 text-[11px]">
              {status.primary_incident_id && (
                <button
                  type="button"
                  onClick={onViewIncident}
                  className="rounded-lg bg-[#F4F4F5] px-2.5 py-1 font-semibold text-[#09090B] hover:bg-white"
                >
                  View Incident ({status.primary_incident_id})
                </button>
              )}
              {lastCompletedAlertId && (
                <button
                  type="button"
                  onClick={() => onOpenAlertById(lastCompletedAlertId)}
                  className="rounded-lg border border-white/[0.1] bg-[#0B0B0D] px-2.5 py-1 text-[#F4F4F5] hover:border-indigo-500/40"
                >
                  Open Last Alert
                </button>
              )}
              <button
                type="button"
                onClick={() => void handleClear()}
                className="ml-auto inline-flex items-center gap-1 rounded-lg border border-white/[0.08] bg-[#0B0B0D] px-2 py-1 text-[#A1A1AA] hover:text-rose-300"
                title="Clear Demo Data"
              >
                <Trash2 className="h-3 w-3" />
              </button>
            </div>
          )}
        </div>
      )}
    </div>
  );
}

