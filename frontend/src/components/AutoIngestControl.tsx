"use client";

import { useCallback, useEffect, useRef, useState } from "react";
import { AlertTriangle, Loader2, Play, Radio, Square, Zap } from "lucide-react";
import { toast } from "sonner";

import {
  fetchAutoIngestStatus,
  runAutoIngestNow,
  startAutoIngest,
  stopAutoIngest,
  type AutoIngestStatus,
} from "@/lib/api";
import { cn } from "@/lib/utils";

interface AutoIngestControlProps {
  onBatchCompleted: () => void;
}

function formatCountdown(isoTarget: string | null, nowMs: number): string {
  if (!isoTarget) return "00:00";
  const targetMs = new Date(isoTarget).getTime();
  if (Number.isNaN(targetMs)) return "00:00";
  const diffSec = Math.max(0, Math.floor((targetMs - nowMs) / 1000));
  const mins = Math.floor(diffSec / 60);
  const secs = diffSec % 60;
  return `${String(mins).padStart(2, "0")}:${String(secs).padStart(2, "0")}`;
}

function formatIdRange(ids: string[]): string {
  if (ids.length === 0) return "—";
  if (ids.length === 1) return ids[0];
  return `${ids[0]}–${ids[ids.length - 1]}`;
}

export function AutoIngestControl({ onBatchCompleted }: AutoIngestControlProps) {
  const [open, setOpen] = useState(false);
  const [status, setStatus] = useState<AutoIngestStatus | null>(null);
  const [busy, setBusy] = useState<"start" | "stop" | "run_now" | null>(null);
  const [intervalSec, setIntervalSec] = useState(300);
  const [batchSize, setBatchSize] = useState(10);
  const [maxRuns, setMaxRuns] = useState(6);
  const [dailyCap, setDailyCap] = useState<number>(60);
  const [nowMs, setNowMs] = useState(() => Date.now());

  const containerRef = useRef<HTMLDivElement>(null);
  const prevRunningRef = useRef(false);
  const prevLastRunAtRef = useRef<string | null>(null);
  const capInitRef = useRef(false);

  const loadStatus = useCallback(async () => {
    try {
      const next = await fetchAutoIngestStatus();
      const wasRunning = prevRunningRef.current;
      const prevRunAt = prevLastRunAtRef.current;

      prevRunningRef.current = next.running_now;
      prevLastRunAtRef.current = next.last_run_at;
      if (!capInitRef.current) {
        setDailyCap(next.daily_cap === null ? 0 : next.daily_cap);
        capInitRef.current = true;
      }
      setStatus(next);

      if ((wasRunning && !next.running_now) || (next.last_run_at && next.last_run_at !== prevRunAt && prevRunAt !== null)) {
        onBatchCompleted();
      }
    } catch {
      // Backend offline
    }
  }, [onBatchCompleted]);

  useEffect(() => {
    void loadStatus();
  }, [loadStatus]);

  // Poll status every 3s while active/running or panel is open
  useEffect(() => {
    const active = Boolean(status?.enabled || status?.running_now || open);
    if (!active) return;
    const timer = setInterval(() => {
      void loadStatus();
    }, 3000);
    return () => clearInterval(timer);
  }, [status?.enabled, status?.running_now, open, loadStatus]);

  // 1s countdown ticker while enabled
  useEffect(() => {
    if (!status?.enabled) return;
    const timer = setInterval(() => setNowMs(Date.now()), 1000);
    return () => clearInterval(timer);
  }, [status?.enabled]);

  // Close popover on outside click
  useEffect(() => {
    if (!open) return;
    function handleOutside(e: MouseEvent) {
      if (containerRef.current && !containerRef.current.contains(e.target as Node)) {
        setOpen(false);
      }
    }
    document.addEventListener("mousedown", handleOutside);
    return () => document.removeEventListener("mousedown", handleOutside);
  }, [open]);

  async function handleStart() {
    setBusy("start");
    try {
      const res = await startAutoIngest({
        interval_seconds: intervalSec,
        batch_size: batchSize,
        max_runs: maxRuns,
        daily_cap: dailyCap,
        run_immediately: true,
      });
      prevRunningRef.current = res.running_now;
      prevLastRunAtRef.current = res.last_run_at;
      setStatus(res);
      toast.success("Auto-Ingest scheduler started");
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "Failed to start Auto-Ingest");
    } finally {
      setBusy(null);
    }
  }

  async function handleStop() {
    setBusy("stop");
    try {
      const res = await stopAutoIngest();
      setStatus(res);
      toast.success("Auto-Ingest stopped");
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "Failed to stop Auto-Ingest");
    } finally {
      setBusy(null);
    }
  }

  async function handleRunNow() {
    setBusy("run_now");
    try {
      const res = await runAutoIngestNow(dailyCap);
      setStatus(res);
      onBatchCompleted();
      const count = res.last_run_summary?.ingested_count ?? 0;
      toast.success(`Ingested ${count} passive IOC(s)`);
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "Batch run failed");
    } finally {
      setBusy(null);
    }
  }

  const isEnabled = Boolean(status?.enabled);
  const isFetching = Boolean(status?.running_now || busy === "run_now");
  const effectiveCap = isEnabled ? status?.daily_cap ?? null : dailyCap === 0 ? null : dailyCap;
  const capReached = Boolean(
    effectiveCap !== null &&
      effectiveCap > 0 &&
      status &&
      status.ingested_last_24h >= effectiveCap
  );
  const countdown = formatCountdown(status?.next_run_at ?? null, nowMs);
  const summary = status?.last_run_summary;

  return (
    <div ref={containerRef} className="relative">
      <button
        type="button"
        onClick={() => setOpen((v) => !v)}
        className={cn(
          "inline-flex h-7 items-center gap-1.5 rounded-[2px] border px-2.5 font-mono text-[11px] transition-colors duration-150",
          isFetching
            ? "border-indigo-500/45 bg-indigo-500/15 text-indigo-200"
            : isEnabled
              ? "border-emerald-500/40 bg-emerald-500/10 text-emerald-300"
              : "border-zinc-800 bg-[#0f1115] text-zinc-400 hover:border-zinc-700 hover:text-zinc-200"
        )}
      >
        {isFetching ? (
          <Loader2 className="h-3 w-3 animate-spin text-indigo-400" />
        ) : (
          <span
            className={cn(
              "h-1.5 w-1.5 rounded-full",
              isEnabled ? "animate-pulse bg-emerald-400" : "bg-zinc-600"
            )}
          />
        )}
        <span>
          {isFetching
            ? "Auto-Ingest: Fetching..."
            : isEnabled
              ? `Auto-Ingest: ON · ${countdown}`
              : "Auto-Ingest: OFF"}
        </span>
      </button>

      {open && (
        <div className="absolute right-0 top-full z-[80] mt-2 w-[420px] max-w-[calc(100vw-2rem)] rounded-[3px] border border-zinc-700 bg-[#0f1115] p-4 opacity-100 shadow-[0_20px_50px_rgba(0,0,0,0.85)] ring-1 ring-white/10">
          <div className="space-y-3">
            <div className="flex items-center justify-between gap-2 border-b border-zinc-800 pb-2.5">
              <div className="flex items-center gap-1.5">
                <Radio className="h-3.5 w-3.5 text-indigo-400" />
                <span className="text-xs font-semibold text-zinc-100">
                  Passive Threat-Feed Auto-Ingest
                </span>
              </div>
              <span
                className={cn(
                  "rounded-[2px] border px-1.5 py-0.5 font-mono text-[10px] uppercase",
                  status?.discord_mode === "LIVE"
                    ? "border-amber-500/40 bg-amber-500/10 text-amber-300"
                    : "border-zinc-800 bg-[#09090b] text-zinc-400"
                )}
              >
                Discord: {status?.discord_mode ?? "DRY RUN"}
              </span>
            </div>

            {(status?.discord_mode === "LIVE" || effectiveCap === null) && (
              <div className="flex items-start gap-2 rounded-[2px] border border-amber-500/30 bg-amber-500/10 px-2.5 py-1.5 text-[11px] leading-snug text-amber-200">
                <AlertTriangle className="mt-0.5 h-3.5 w-3.5 shrink-0 text-amber-400" />
                <span>
                  External AbuseIPDB &amp; Gemini API quotas still apply.
                  {status?.discord_mode === "LIVE" && (
                    <>
                      {" "}
                      Discord webhook is <strong>LIVE</strong> — switch SOAR Mode to{" "}
                      <span className="font-mono">DRY RUN</span> in Policy &amp; Memory while testing.
                    </>
                  )}
                </span>
              </div>
            )}

            {capReached && (
              <div className="flex items-start gap-2 rounded-[2px] border border-amber-500/40 bg-amber-500/15 px-2.5 py-1.5 font-mono text-[10px] text-amber-200">
                <AlertTriangle className="mt-0.5 h-3.5 w-3.5 shrink-0 text-amber-400" />
                <span>24h cap reached — raise cap or choose Unlimited.</span>
              </div>
            )}

            {/* Controls */}
            <div className="grid grid-cols-2 gap-2 sm:grid-cols-4">
              <div>
                <label className="block font-mono text-[10px] uppercase text-zinc-500">
                  Interval
                </label>
                <select
                  value={intervalSec}
                  disabled={isEnabled}
                  onChange={(e) => setIntervalSec(Number(e.target.value))}
                  className="mt-1 h-7 w-full rounded-[2px] border border-zinc-800 bg-[#09090b] px-2 font-mono text-[11px] text-zinc-200 focus:border-zinc-600 focus:outline-none disabled:opacity-50"
                >
                  <option value={300}>5m</option>
                  <option value={600}>10m</option>
                  <option value={900}>15m</option>
                  <option value={1800}>30m</option>
                  <option value={3600}>60m</option>
                </select>
              </div>
              <div>
                <label className="block font-mono text-[10px] uppercase text-zinc-500">
                  Batch
                </label>
                <select
                  value={batchSize}
                  disabled={isEnabled}
                  onChange={(e) => setBatchSize(Number(e.target.value))}
                  className="mt-1 h-7 w-full rounded-[2px] border border-zinc-800 bg-[#09090b] px-2 font-mono text-[11px] text-zinc-200 focus:border-zinc-600 focus:outline-none disabled:opacity-50"
                >
                  <option value={3}>3 IPs</option>
                  <option value={5}>5 IPs</option>
                  <option value={10}>10 IPs</option>
                </select>
              </div>
              <div>
                <label className="block font-mono text-[10px] uppercase text-zinc-500">
                  Max Runs
                </label>
                <select
                  value={maxRuns}
                  disabled={isEnabled}
                  onChange={(e) => setMaxRuns(Number(e.target.value))}
                  className="mt-1 h-7 w-full rounded-[2px] border border-zinc-800 bg-[#09090b] px-2 font-mono text-[11px] text-zinc-200 focus:border-zinc-600 focus:outline-none disabled:opacity-50"
                >
                  <option value={3}>3 runs</option>
                  <option value={6}>6 runs</option>
                  <option value={12}>12 runs</option>
                </select>
              </div>
              <div>
                <label className="block font-mono text-[10px] uppercase text-zinc-500">
                  24h Cap
                </label>
                <select
                  value={dailyCap}
                  disabled={isEnabled}
                  onChange={(e) => setDailyCap(Number(e.target.value))}
                  className="mt-1 h-7 w-full rounded-[2px] border border-zinc-800 bg-[#09090b] px-2 font-mono text-[11px] text-zinc-200 focus:border-zinc-600 focus:outline-none disabled:opacity-50"
                >
                  <option value={60}>60</option>
                  <option value={150}>150</option>
                  <option value={300}>300</option>
                  <option value={0}>Unlimited</option>
                </select>
              </div>
            </div>

            <div className="flex items-center gap-2">
              {isEnabled ? (
                <button
                  type="button"
                  disabled={busy !== null}
                  onClick={() => void handleStop()}
                  className="inline-flex h-7 flex-1 items-center justify-center gap-1.5 rounded-[2px] border border-rose-500/40 bg-rose-500/15 px-2.5 text-xs font-medium text-rose-200 hover:bg-rose-500/25 disabled:opacity-50"
                >
                  <Square className="h-3 w-3 fill-current" />
                  {busy === "stop" ? "Stopping..." : "Stop"}
                </button>
              ) : (
                <button
                  type="button"
                  disabled={busy !== null || capReached}
                  onClick={() => void handleStart()}
                  className="inline-flex h-7 flex-1 items-center justify-center gap-1.5 rounded-[2px] border border-emerald-500/40 bg-emerald-500/15 px-2.5 text-xs font-medium text-emerald-200 hover:bg-emerald-500/25 disabled:opacity-50"
                >
                  <Play className="h-3 w-3 fill-current" />
                  {busy === "start" ? "Starting..." : "Start Auto-Ingest"}
                </button>
              )}

              <button
                type="button"
                disabled={isFetching || busy !== null || capReached}
                onClick={() => void handleRunNow()}
                className="inline-flex h-7 items-center justify-center gap-1.5 rounded-[2px] border border-zinc-700 bg-[#09090b] px-2.5 text-xs font-medium text-zinc-200 hover:border-zinc-500 hover:bg-zinc-900 disabled:opacity-50"
              >
                {isFetching ? (
                  <Loader2 className="h-3 w-3 animate-spin" />
                ) : (
                  <Zap className="h-3 w-3 text-indigo-400" />
                )}
                Run 1 Batch Now
              </button>
            </div>

            {/* Live Status Rows */}
            <dl className="space-y-1.5 rounded-[2px] border border-zinc-800 bg-[#09090b] p-2.5 font-mono text-[11px] tabular-nums">
              <div className="flex items-center justify-between">
                <dt className="text-zinc-500">Runs</dt>
                <dd className="text-zinc-200">
                  {status ? `${status.runs_completed} / ${status.max_runs}` : "0 / 6"}
                </dd>
              </div>
              <div className="flex items-center justify-between">
                <dt className="text-zinc-500">24h Cap</dt>
                <dd className={cn(capReached ? "text-amber-300" : "text-zinc-200")}>
                  {status
                    ? `${status.ingested_last_24h} / ${effectiveCap === null ? "Unlimited" : effectiveCap}`
                    : `0 / ${effectiveCap === null ? "Unlimited" : effectiveCap}`}
                </dd>
              </div>
              <div className="flex items-center justify-between">
                <dt className="text-zinc-500">Next run</dt>
                <dd className="text-zinc-200">{isEnabled ? countdown : "—"}</dd>
              </div>
              <div className="border-t border-zinc-800/80 pt-1.5">
                <dt className="text-zinc-500">Last batch</dt>
                {summary ? (
                  <dd className="mt-0.5 space-y-0.5 text-[10px] text-zinc-300">
                    <div>
                      +{summary.ingested_count} ingested · {summary.distinct_subnets} /16 subnets ·{" "}
                      {summary.skipped_dedup_count} deduped
                    </div>
                    <div className="truncate text-zinc-400" title={summary.feeds_used.join(", ")}>
                      Feeds: {summary.feeds_used.join(", ") || "—"} · IDs:{" "}
                      {formatIdRange(summary.created_ids)}
                    </div>
                  </dd>
                ) : (
                  <dd className="mt-0.5 text-[10px] text-zinc-500">No batch run yet</dd>
                )}
              </div>
            </dl>

            {(status?.stop_reason || status?.last_error) && (
              <div className="rounded-[2px] border border-zinc-800 bg-[#09090b] px-2.5 py-1.5 font-mono text-[10px] text-amber-300">
                {status.last_error || status.stop_reason}
              </div>
            )}

            <p className="border-t border-zinc-800/80 pt-2 text-[10px] leading-relaxed text-zinc-500">
              Source: passive public IOCs via <span className="font-mono">--global-bundle</span>{" "}
              (24h dedup + diverse /16 sampling, not simulated data).
            </p>
          </div>
        </div>
      )}
    </div>
  );
}

