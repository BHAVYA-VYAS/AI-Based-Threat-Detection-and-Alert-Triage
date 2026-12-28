"use client";

import { useEffect, useState } from "react";
import { Loader2, Play, Sparkles, Trash2, X } from "lucide-react";
import { toast } from "sonner";

import {
  fetchDemoScenarios,
  resetDemoData,
  startDemoRun,
  type DemoScenario,
  type DemoStatusResponse,
} from "@/lib/api";
import { cn } from "@/lib/utils";

interface LaunchDemoModalProps {
  open: boolean;
  onClose: () => void;
  demoStatus: DemoStatusResponse | null;
  onDemoStarted: (status: DemoStatusResponse) => void;
  onDemoReset: () => void;
}

export function LaunchDemoModal({
  open,
  onClose,
  demoStatus,
  onDemoStarted,
  onDemoReset,
}: LaunchDemoModalProps) {
  const [scenarios, setScenarios] = useState<DemoScenario[]>([]);
  const [selectedId, setSelectedId] = useState<DemoScenario["id"]>("web_intrusion_campaign");
  const [pace, setPace] = useState<"fast" | "presentation">("fast");
  const [notifyDiscord, setNotifyDiscord] = useState(false);
  const [busy, setBusy] = useState(false);
  const [confirmClear, setConfirmClear] = useState(false);
  const [clearing, setClearing] = useState(false);

  useEffect(() => {
    if (!open) {
      setConfirmClear(false);
      return;
    }
    fetchDemoScenarios()
      .then((list) => {
        setScenarios(list);
        if (list.length > 0 && !list.some((s) => s.id === selectedId)) {
          setSelectedId(list[0].id);
        }
      })
      .catch(() => {});
  }, [open, selectedId]);

  if (!open) return null;

  const isRunning = demoStatus?.status === "running";
  const demoCount = demoStatus?.demo_alert_count ?? 0;

  async function handleStart() {
    setBusy(true);
    try {
      const started = await startDemoRun({
        scenario_id: selectedId,
        interval_sec: pace === "fast" ? 1.0 : 3.0,
        notify_discord: notifyDiscord,
      });
      toast.success("Interactive demo started");
      onDemoStarted(started);
      onClose();
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "Failed to start demo");
    } finally {
      setBusy(false);
    }
  }

  async function handleClear() {
    setClearing(true);
    try {
      const res = await resetDemoData();
      toast.success(`Cleared ${res.removed_alerts} demo alert(s)`);
      setConfirmClear(false);
      onDemoReset();
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "Failed to clear demo data");
    } finally {
      setClearing(false);
    }
  }

  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center bg-black/75 px-4 backdrop-blur-sm"
      onClick={onClose}
    >
      <div
        className="w-full max-w-2xl overflow-hidden rounded-xl border border-white/[0.12] bg-[#0F0F12] shadow-2xl"
        onClick={(e) => e.stopPropagation()}
      >
        <div className="flex items-center justify-between border-b border-white/[0.08] px-5 py-4">
          <div className="flex items-center gap-2">
            <Sparkles className="h-4 w-4 text-indigo-300" />
            <div>
              <h2 className="text-sm font-semibold text-[#F4F4F5]">
                Interactive SOC Demo Runner
              </h2>
              <p className="text-xs text-[#71717A]">
                Stream safe RFC 5737 scenarios through XGBoost → Gemini → Evidence Verifier.
              </p>
            </div>
          </div>
          <button
            type="button"
            onClick={onClose}
            className="rounded p-1 text-[#71717A] hover:bg-white/[0.06] hover:text-[#F4F4F5]"
          >
            <X className="h-4 w-4" />
          </button>
        </div>

        <div className="space-y-5 p-5">
          {/* Scenario Cards */}
          <div className="grid gap-3 md:grid-cols-3">
            {scenarios.map((sc) => {
              const active = selectedId === sc.id;
              return (
                <button
                  key={sc.id}
                  type="button"
                  onClick={() => setSelectedId(sc.id)}
                  className={cn(
                    "flex flex-col justify-between rounded-xl border p-3.5 text-left transition-all duration-150",
                    active
                      ? "border-indigo-400 bg-indigo-500/10 ring-1 ring-indigo-500/30"
                      : "border-white/[0.08] bg-[#0B0B0D] hover:border-white/[0.16]"
                  )}
                >
                  <div>
                    <div className="flex items-center justify-between gap-2">
                      <span className="text-xs font-semibold text-[#F4F4F5]">
                        {sc.title}
                      </span>
                      <span className="rounded bg-white/[0.06] px-1.5 py-0.5 font-mono text-[10px] text-[#A1A1AA]">
                        {sc.step_count} steps
                      </span>
                    </div>
                    <p className="mt-1.5 text-[11px] leading-relaxed text-[#A1A1AA]">
                      {sc.subtitle}
                    </p>
                  </div>
                  <div className="mt-3 space-y-1 border-t border-white/[0.06] pt-2">
                    {sc.preview_labels.slice(0, 3).map((lbl) => (
                      <div
                        key={lbl}
                        className="truncate font-mono text-[10px] text-[#71717A]"
                      >
                        • {lbl}
                      </div>
                    ))}
                  </div>
                </button>
              );
            })}
          </div>

          {/* Controls Row */}
          <div className="grid gap-3 sm:grid-cols-2">
            <div className="rounded-xl border border-white/[0.08] bg-[#0B0B0D] p-3.5">
              <div className="text-[11px] font-medium uppercase tracking-wider text-[#71717A]">
                Replay Pace
              </div>
              <div className="mt-2 grid grid-cols-2 gap-2 text-xs">
                <button
                  type="button"
                  onClick={() => setPace("fast")}
                  className={cn(
                    "rounded-lg border px-2.5 py-1.5 font-medium",
                    pace === "fast"
                      ? "border-indigo-500/45 bg-indigo-500/15 text-indigo-200"
                      : "border-white/[0.08] bg-[#0F0F12] text-[#A1A1AA]"
                  )}
                >
                  Fast (1s gap)
                </button>
                <button
                  type="button"
                  onClick={() => setPace("presentation")}
                  className={cn(
                    "rounded-lg border px-2.5 py-1.5 font-medium",
                    pace === "presentation"
                      ? "border-indigo-500/45 bg-indigo-500/15 text-indigo-200"
                      : "border-white/[0.08] bg-[#0F0F12] text-[#A1A1AA]"
                  )}
                >
                  Presentation (3s)
                </button>
              </div>
            </div>

            <div className="rounded-xl border border-white/[0.08] bg-[#0B0B0D] p-3.5">
              <div className="text-[11px] font-medium uppercase tracking-wider text-[#71717A]">
                Discord Webhook
              </div>
              <div className="mt-2 grid grid-cols-2 gap-2 text-xs">
                <button
                  type="button"
                  onClick={() => setNotifyDiscord(false)}
                  className={cn(
                    "rounded-lg border px-2.5 py-1.5 font-medium",
                    !notifyDiscord
                      ? "border-emerald-500/40 bg-emerald-500/15 text-emerald-200"
                      : "border-white/[0.08] bg-[#0F0F12] text-[#A1A1AA]"
                  )}
                >
                  OFF — Dry Run
                </button>
                <button
                  type="button"
                  onClick={() => setNotifyDiscord(true)}
                  className={cn(
                    "rounded-lg border px-2.5 py-1.5 font-medium",
                    notifyDiscord
                      ? "border-rose-500/40 bg-rose-500/15 text-rose-200"
                      : "border-white/[0.08] bg-[#0F0F12] text-[#A1A1AA]"
                  )}
                >
                  ON — Live Embeds
                </button>
              </div>
            </div>
          </div>

          {/* Footer */}
          <div className="flex flex-wrap items-center justify-between gap-3 border-t border-white/[0.08] pt-4">
            <div>
              {demoCount > 0 && !confirmClear && (
                <button
                  type="button"
                  onClick={() => setConfirmClear(true)}
                  className="inline-flex items-center gap-1.5 rounded-lg border border-white/[0.1] bg-[#0B0B0D] px-3 py-1.5 text-xs text-[#A1A1AA] hover:border-rose-500/40 hover:text-rose-300"
                >
                  <Trash2 className="h-3.5 w-3.5" />
                  Clear Demo Data ({demoCount})
                </button>
              )}
              {confirmClear && (
                <div className="flex items-center gap-2 text-xs">
                  <span className="text-rose-300">Remove {demoCount} demo alerts?</span>
                  <button
                    type="button"
                    disabled={clearing}
                    onClick={() => void handleClear()}
                    className="rounded-lg border border-rose-500/40 bg-rose-500/20 px-2.5 py-1 font-medium text-rose-200 hover:bg-rose-500/30"
                  >
                    {clearing ? "Clearing..." : "Confirm"}
                  </button>
                  <button
                    type="button"
                    onClick={() => setConfirmClear(false)}
                    className="text-[#71717A] hover:text-[#F4F4F5]"
                  >
                    Cancel
                  </button>
                </div>
              )}
            </div>

            <button
              type="button"
              disabled={busy || isRunning}
              onClick={() => void handleStart()}
              className="inline-flex items-center gap-2 rounded-lg bg-[#F4F4F5] px-4 py-2 text-xs font-semibold text-[#09090B] hover:bg-white disabled:cursor-not-allowed disabled:opacity-50"
            >
              {busy || isRunning ? (
                <>
                  <Loader2 className="h-3.5 w-3.5 animate-spin" />
                  {isRunning ? "Demo Already Running..." : "Starting..."}
                </>
              ) : (
                <>
                  <Play className="h-3.5 w-3.5 fill-current" />
                  Start Live Demo
                </>
              )}
            </button>
          </div>
        </div>
      </div>
    </div>
  );
}

