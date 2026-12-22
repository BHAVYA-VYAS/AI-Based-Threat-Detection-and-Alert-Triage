"use client";

import type { AlertInput, Severity } from "@/lib/api";

interface AlertQueueTabProps {
  alerts: AlertInput[];
  selectedAlertId: string;
  loading: boolean;
  isLiveData: boolean;
  onSelectAndInvestigate: (alert: AlertInput) => void;
}

const SEVERITY_STYLES: Record<Severity, string> = {
  critical: "bg-red-500/15 text-red-300 border-red-500/40",
  high: "bg-orange-500/15 text-orange-300 border-orange-500/40",
  medium: "bg-amber-500/15 text-amber-300 border-amber-500/40",
  low: "bg-emerald-500/15 text-emerald-300 border-emerald-500/40",
};

export function AlertQueueTab({
  alerts,
  selectedAlertId,
  loading,
  isLiveData,
  onSelectAndInvestigate,
}: AlertQueueTabProps) {
  return (
    <section className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div>
          <h2 className="text-lg font-semibold text-slate-100">Incoming Alert Queue</h2>
          <p className="text-sm text-slate-400">
            Select an alert to run Stage 1 XGBoost triage in Investigation View.
          </p>
        </div>
        <span className="rounded-md border border-slate-700 bg-surface-900 px-3 py-1 text-xs text-slate-300">
          {loading
            ? "Loading alerts..."
            : `${alerts.length} ${isLiveData ? "SecAlertBench" : "fallback"} alerts`}
        </span>
      </div>

      <div className="overflow-hidden rounded-xl border border-slate-800 bg-surface-900">
        <table className="w-full text-left text-sm">
          <thead className="border-b border-slate-800 bg-surface-800/60 text-xs uppercase tracking-wider text-slate-400">
            <tr>
              <th className="px-4 py-3">Alert ID</th>
              <th className="px-4 py-3">Title</th>
              <th className="px-4 py-3">Severity</th>
              <th className="px-4 py-3">Source</th>
              <th className="px-4 py-3 text-right">Action</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-800/80">
            {alerts.map((alert) => {
              const isSelected = alert.alert_id === selectedAlertId;
              return (
                <tr
                  key={alert.alert_id}
                  className={isSelected ? "bg-sky-500/5" : "hover:bg-surface-800/40"}
                >
                  <td className="px-4 py-3 font-mono text-xs text-sky-300">
                    {alert.alert_id}
                  </td>
                  <td className="px-4 py-3 font-medium text-slate-100">{alert.title}</td>
                  <td className="px-4 py-3">
                    <span
                      className={`inline-flex rounded-full border px-2.5 py-0.5 text-xs font-medium uppercase ${SEVERITY_STYLES[alert.severity]}`}
                    >
                      {alert.severity}
                    </span>
                  </td>
                  <td className="px-4 py-3 font-mono text-xs text-slate-400">{alert.source}</td>
                  <td className="px-4 py-3 text-right">
                    <button
                      type="button"
                      onClick={() => onSelectAndInvestigate(alert)}
                      className="rounded-lg bg-sky-600 px-3 py-1.5 text-xs font-medium text-white transition hover:bg-sky-500"
                    >
                      Investigate
                    </button>
                  </td>
                </tr>
              );
            })}
          </tbody>
        </table>
      </div>
    </section>
  );
}
