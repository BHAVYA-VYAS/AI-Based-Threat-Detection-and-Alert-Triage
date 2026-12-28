"use client";

import { useCallback, useEffect, useState } from "react";
import {
  BarChart3,
  ListFilter,
  Microscope,
  RefreshCw,
  Shield,
} from "lucide-react";

import { AlertQueueTab } from "@/components/AlertQueueTab";
import { BenchmarkMetricsTab } from "@/components/BenchmarkMetricsTab";
import { InvestigationViewTab } from "@/components/InvestigationViewTab";
import {
  fetchAlerts,
  fetchHealth,
  fetchMetrics,
  triageAlert,
  type AlertInput,
  type BenchmarkMetricsResponse,
  type TriageResponse,
} from "@/lib/api";
import { SAMPLE_ALERTS } from "@/lib/mockAlerts";
import { cn } from "@/lib/utils";

type TabId = "queue" | "investigation" | "metrics";

const NAV_ITEMS: { id: TabId; label: string; icon: typeof ListFilter }[] = [
  { id: "queue", label: "Alert Queue", icon: ListFilter },
  { id: "investigation", label: "Investigation", icon: Microscope },
  { id: "metrics", label: "Benchmark Metrics", icon: BarChart3 },
];

export default function HomePage() {
  const [activeTab, setActiveTab] = useState<TabId>("queue");
  const [alerts, setAlerts] = useState<AlertInput[]>(SAMPLE_ALERTS);
  const [alertsLoading, setAlertsLoading] = useState(true);
  const [isLiveData, setIsLiveData] = useState(false);
  const [autoRefresh, setAutoRefresh] = useState(false);

  const [selectedAlert, setSelectedAlert] = useState<AlertInput>(SAMPLE_ALERTS[0]);
  const [triageResult, setTriageResult] = useState<TriageResponse | null>(null);
  const [triageLoading, setTriageLoading] = useState(false);
  const [triageError, setTriageError] = useState<string | null>(null);

  const [metrics, setMetrics] = useState<BenchmarkMetricsResponse | null>(null);
  const [metricsLoading, setMetricsLoading] = useState(true);

  const [apiStatus, setApiStatus] = useState<"checking" | "online" | "offline">("checking");

  const refreshAlerts = useCallback(async () => {
    try {
      const data = await fetchAlerts(20);
      if (data.length > 0) {
        setAlerts(data);
        setSelectedAlert((prev) =>
          data.some((a) => a.alert_id === prev.alert_id) ? prev : data[0]
        );
        setIsLiveData(true);
        setApiStatus("online");
      }
    } catch {
      // Keep existing alerts if backend is offline
    } finally {
      setAlertsLoading(false);
    }
  }, []);

  useEffect(() => {
    let active = true;

    fetchHealth()
      .then(() => {
        if (active) setApiStatus("online");
      })
      .catch(() => {
        if (active) setApiStatus("offline");
      });

    void refreshAlerts();

    fetchMetrics()
      .then((data) => {
        if (active) setMetrics(data);
      })
      .catch(() => {
        // Backend offline; metrics tab shows instructions
      })
      .finally(() => {
        if (active) setMetricsLoading(false);
      });

    return () => {
      active = false;
    };
  }, [refreshAlerts]);

  useEffect(() => {
    if (!autoRefresh) return;
    const timer = setInterval(() => {
      void refreshAlerts();
    }, 5000);
    return () => clearInterval(timer);
  }, [autoRefresh, refreshAlerts]);

  async function handleRunTriage(alert: AlertInput) {
    setTriageLoading(true);
    setTriageError(null);
    try {
      const response = await triageAlert(alert);
      setTriageResult(response);
      setApiStatus("online");
    } catch (err) {
      setTriageError(
        err instanceof Error ? err.message : "Failed to reach triage backend."
      );
      setTriageResult(null);
    } finally {
      setTriageLoading(false);
    }
  }

  function handleSelectAndInvestigate(alert: AlertInput) {
    setSelectedAlert(alert);
    setTriageResult(null);
    setActiveTab("investigation");
    void handleRunTriage(alert);
  }

  const breadcrumbSuffix =
    activeTab === "queue"
      ? "Alert Queue"
      : activeTab === "investigation"
        ? `Investigation / ${selectedAlert.alert_id}`
        : "Benchmark Metrics";

  return (
    <div className="flex min-h-screen flex-col bg-[#09090B] text-[#F4F4F5] lg:flex-row">
      {/* Persistent Left Navigation Rail (~220px on desktop) */}
      <aside className="flex shrink-0 flex-col justify-between border-b border-white/[0.08] bg-[#0B0B0D] lg:sticky lg:top-0 lg:h-screen lg:w-[228px] lg:border-b-0 lg:border-r">
        <div>
          <div className="flex items-center gap-2.5 border-b border-white/[0.08] px-4 py-3.5">
            <div className="flex h-7 w-7 items-center justify-center rounded-lg border border-indigo-500/35 bg-indigo-500/15">
              <Shield className="h-4 w-4 text-indigo-300" />
            </div>
            <div>
              <div className="text-sm font-semibold tracking-tight text-[#F4F4F5]">
                SecAlertBench
              </div>
              <div className="text-[11px] text-[#71717A]">SOC Console</div>
            </div>
          </div>

          <nav className="flex gap-1 overflow-x-auto p-2.5 lg:flex-col">
            {NAV_ITEMS.map((item) => {
              const Icon = item.icon;
              const isActive = activeTab === item.id;
              return (
                <button
                  key={item.id}
                  type="button"
                  onClick={() => setActiveTab(item.id)}
                  className={cn(
                    "flex items-center justify-between gap-2 whitespace-nowrap rounded-lg px-3 py-2 text-xs font-medium transition-colors duration-150 focus-visible:outline-none focus-visible:ring-1 focus-visible:ring-white/20",
                    isActive
                      ? "bg-white/[0.08] text-[#F4F4F5]"
                      : "text-[#A1A1AA] hover:bg-white/[0.04] hover:text-[#F4F4F5]"
                  )}
                >
                  <span className="flex items-center gap-2.5">
                    <Icon
                      className={cn(
                        "h-4 w-4",
                        isActive ? "text-indigo-300" : "text-[#71717A]"
                      )}
                    />
                    {item.label}
                  </span>
                  {item.id === "queue" && (
                    <span className="rounded bg-white/[0.06] px-1.5 py-0.5 font-mono text-[10px] tabular-nums text-[#A1A1AA]">
                      {alerts.length}
                    </span>
                  )}
                </button>
              );
            })}
          </nav>
        </div>

        {/* Footer API Status */}
        <div className="hidden border-t border-white/[0.08] px-4 py-3 lg:block">
          <div className="flex items-center gap-2 text-xs">
            <span
              className={cn(
                "h-2 w-2 rounded-full",
                apiStatus === "online"
                  ? "bg-emerald-400"
                  : apiStatus === "offline"
                    ? "bg-rose-400"
                    : "bg-amber-400"
              )}
            />
            <span className="text-[#A1A1AA]">
              {apiStatus === "online"
                ? "API Connected"
                : apiStatus === "offline"
                  ? "API Offline"
                  : "Connecting..."}
            </span>
          </div>
        </div>
      </aside>

      {/* Main Content Column */}
      <div className="flex min-w-0 flex-1 flex-col">
        {/* Slim Sticky Top Bar (52px) */}
        <header className="sticky top-0 z-20 flex h-[52px] items-center justify-between gap-3 border-b border-white/[0.08] bg-[#09090B]/90 px-5 backdrop-blur">
          <div className="flex items-center gap-2 truncate text-xs">
            <span className="text-[#71717A]">Console</span>
            <span className="text-[#71717A]">/</span>
            <span className="truncate font-medium text-[#F4F4F5]">{breadcrumbSuffix}</span>
          </div>

          <div className="flex items-center gap-2">
            <button
              type="button"
              onClick={() => setAutoRefresh((v) => !v)}
              className={cn(
                "inline-flex items-center gap-2 rounded-lg border px-2.5 py-1 text-xs font-medium transition-colors duration-150",
                autoRefresh
                  ? "border-emerald-500/35 bg-emerald-500/10 text-emerald-300"
                  : "border-white/[0.08] bg-[#0F0F12] text-[#A1A1AA] hover:text-[#F4F4F5]"
              )}
            >
              <span
                className={cn(
                  "h-1.5 w-1.5 rounded-full",
                  autoRefresh ? "animate-pulse bg-emerald-400" : "bg-[#71717A]"
                )}
              />
              <span className="hidden sm:inline">Auto-refresh (5s)</span>
              <span className="sm:hidden">5s</span>
            </button>

            <button
              type="button"
              onClick={() => void refreshAlerts()}
              title="Refresh alerts"
              className="inline-flex h-7 w-7 items-center justify-center rounded-lg border border-white/[0.08] bg-[#0F0F12] text-[#A1A1AA] transition-colors duration-150 hover:text-[#F4F4F5]"
            >
              <RefreshCw className="h-3.5 w-3.5" />
            </button>
          </div>
        </header>

        <main className="mx-auto w-full max-w-[1400px] flex-1 p-5 lg:p-6">
          {activeTab === "queue" && (
            <AlertQueueTab
              alerts={alerts}
              selectedAlertId={selectedAlert.alert_id}
              loading={alertsLoading}
              isLiveData={isLiveData}
              autoRefresh={autoRefresh}
              onSelectAndInvestigate={handleSelectAndInvestigate}
            />
          )}
          {activeTab === "investigation" && (
            <InvestigationViewTab
              alert={selectedAlert}
              triageResult={triageResult}
              loading={triageLoading}
              error={triageError}
              onRunTriage={handleRunTriage}
            />
          )}
          {activeTab === "metrics" && (
            <BenchmarkMetricsTab metrics={metrics} loading={metricsLoading} />
          )}
        </main>
      </div>
    </div>
  );
}
