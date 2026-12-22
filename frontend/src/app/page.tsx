"use client";

import { useCallback, useEffect, useState } from "react";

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

type TabId = "queue" | "investigation" | "metrics";

const TABS: { id: TabId; label: string }[] = [
  { id: "queue", label: "Alert Queue" },
  { id: "investigation", label: "Investigation View" },
  { id: "metrics", label: "Benchmark Metrics" },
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

  return (
    <div className="min-h-screen bg-surface-950 text-slate-100">
      <header className="border-b border-slate-800 bg-surface-900/80 backdrop-blur">
        <div className="mx-auto flex max-w-6xl flex-wrap items-center justify-between gap-4 px-6 py-4">
          <div>
            <h1 className="text-xl font-bold tracking-tight text-white">
              SecAlertBench Triage
            </h1>
            <p className="text-xs text-slate-400">
              Evidence-Grounded AI Threat Detection &amp; Alert Triage
            </p>
          </div>

          <div className="flex items-center gap-2 rounded-full border border-slate-700 bg-surface-950 px-3 py-1 text-xs">
            <span
              className={`h-2 w-2 rounded-full ${
                apiStatus === "online"
                  ? "bg-emerald-400"
                  : apiStatus === "offline"
                    ? "bg-red-400"
                    : "bg-amber-400"
              }`}
            />
            <span className="text-slate-300">
              API:{" "}
              {apiStatus === "online"
                ? "Connected"
                : apiStatus === "offline"
                  ? "Offline"
                  : "Checking..."}
            </span>
          </div>
        </div>

        <nav className="mx-auto flex max-w-6xl gap-1 px-6">
          {TABS.map((tab) => {
            const isActive = activeTab === tab.id;
            return (
              <button
                key={tab.id}
                type="button"
                onClick={() => setActiveTab(tab.id)}
                className={`border-b-2 px-4 py-2.5 text-sm font-medium transition ${
                  isActive
                    ? "border-sky-400 text-sky-300"
                    : "border-transparent text-slate-400 hover:text-slate-200"
                }`}
              >
                {tab.label}
              </button>
            );
          })}
        </nav>
      </header>

      <main className="mx-auto max-w-6xl px-6 py-8">
        {activeTab === "queue" && (
          <AlertQueueTab
            alerts={alerts}
            selectedAlertId={selectedAlert.alert_id}
            loading={alertsLoading}
            isLiveData={isLiveData}
            autoRefresh={autoRefresh}
            onToggleAutoRefresh={() => setAutoRefresh((v) => !v)}
            onRefreshNow={() => void refreshAlerts()}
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
  );
}
