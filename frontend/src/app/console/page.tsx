"use client";

import Link from "next/link";
import { useCallback, useEffect, useState } from "react";
import {
  ArrowLeft,
  BarChart3,
  Brain,
  GitMerge,
  Globe,
  History,
  ListFilter,
  MailWarning,
  Microscope,
  Play,
  RefreshCw,
  Shield,
  Workflow,
} from "lucide-react";
import { toast } from "sonner";

import { AlertQueueTab } from "@/components/AlertQueueTab";
import { AutoIngestControl } from "@/components/AutoIngestControl";
import { BenchmarkMetricsTab } from "@/components/BenchmarkMetricsTab";
import { CommandPalette, type NavTabId } from "@/components/CommandPalette";
import { DemoProgressDock } from "@/components/DemoProgressDock";
import { HistoryTab } from "@/components/HistoryTab";
import { IncidentsTab } from "@/components/IncidentsTab";
import { InvestigationViewTab } from "@/components/InvestigationViewTab";
import { LaunchDemoModal } from "@/components/LaunchDemoModal";
import { PhishingAnalyserTab } from "@/components/PhishingAnalyserTab";
import { PlaybooksTab } from "@/components/PlaybooksTab";
import { PolicyMemoryTab } from "@/components/PolicyMemoryTab";
import { ThreatIntelTab } from "@/components/ThreatIntelTab";
import {
  fetchAlerts,
  fetchContextRules,
  fetchDemoStatus,
  fetchHealth,
  fetchIncidents,
  fetchMetrics,
  fetchOpsKpis,
  fetchPolicies,
  fetchThreatIntelSummary,
  triageAlert,
  type AlertInput,
  type AnalystFeedback,
  type BenchmarkMetricsResponse,
  type ContextRule,
  type CorrelatedIncident,
  type DemoStatusResponse,
  type OpsKPIs,
  type ReviewStatus,
  type SocPolicies,
  type ThreatIntelSummary,
  type TriageResponse,
} from "@/lib/api";
import { SAMPLE_ALERTS } from "@/lib/mockAlerts";
import { cn } from "@/lib/utils";

const NAV_ITEMS: { id: NavTabId; label: string; icon: typeof ListFilter }[] = [
  { id: "queue", label: "Alert Queue", icon: ListFilter },
  { id: "incidents", label: "Incidents", icon: GitMerge },
  { id: "investigation", label: "Investigation", icon: Microscope },
  { id: "history", label: "History", icon: History },
  { id: "intel", label: "Threat Intel", icon: Globe },
  { id: "phishing", label: "Phishing Analyser", icon: MailWarning },
  { id: "playbooks", label: "Playbooks", icon: Workflow },
  { id: "metrics", label: "Benchmark Metrics", icon: BarChart3 },
  { id: "policy", label: "Policy & Memory", icon: Brain },
];

const DEFAULT_POLICIES: SocPolicies = {
  auto_notify_threshold: "true_positive_only",
  require_approval_block_ip: "false",
  soar_mode: "active",
};

export default function ConsolePage() {
  const [activeTab, setActiveTab] = useState<NavTabId>("queue");
  const [alerts, setAlerts] = useState<AlertInput[]>(SAMPLE_ALERTS);
  const [alertsLoading, setAlertsLoading] = useState(true);
  const [isLiveData, setIsLiveData] = useState(false);
  const [autoRefresh, setAutoRefresh] = useState(false);
  const [queueSearch, setQueueSearch] = useState("");

  const [incidents, setIncidents] = useState<CorrelatedIncident[]>([]);
  const [incidentsLoading, setIncidentsLoading] = useState(true);
  const [opsKpis, setOpsKpis] = useState<OpsKPIs | null>(null);
  const [intelSummary, setIntelSummary] = useState<ThreatIntelSummary | null>(null);
  const [intelLoading, setIntelLoading] = useState(true);

  const [rules, setRules] = useState<ContextRule[]>([]);
  const [policies, setPolicies] = useState<SocPolicies>(DEFAULT_POLICIES);
  const [paletteOpen, setPaletteOpen] = useState(false);
  const [demoModalOpen, setDemoModalOpen] = useState(false);
  const [demoStatus, setDemoStatus] = useState<DemoStatusResponse | null>(null);

  const [selectedAlert, setSelectedAlert] = useState<AlertInput>(SAMPLE_ALERTS[0]);
  const [triageResult, setTriageResult] = useState<TriageResponse | null>(null);
  const [triageLoading, setTriageLoading] = useState(false);
  const [triageError, setTriageError] = useState<string | null>(null);
  const [reinvestigateBanner, setReinvestigateBanner] = useState<{
    alertId: string;
    runNumber: number;
  } | null>(null);
  const [viewArchivedFlag, setViewArchivedFlag] = useState(false);

  const [metrics, setMetrics] = useState<BenchmarkMetricsResponse | null>(null);
  const [metricsLoading, setMetricsLoading] = useState(true);

  const [apiStatus, setApiStatus] = useState<"checking" | "online" | "offline">("checking");
  const [shortcutLabel, setShortcutLabel] = useState("Ctrl+K");

  const refreshAlerts = useCallback(async () => {
    try {
      const [alertData, incidentData, kpiData, intelData] = await Promise.all([
        fetchAlerts(50, 50),
        fetchIncidents(60).catch(() => []),
        fetchOpsKpis().catch(() => null),
        fetchThreatIntelSummary().catch(() => null),
      ]);
      if (alertData.length > 0) {
        setAlerts(alertData);
        setSelectedAlert((prev) => {
          const match = alertData.find((a) => a.alert_id === prev.alert_id);
          return match || alertData[0];
        });
        setIsLiveData(true);
        setApiStatus("online");
      }
      setIncidents(incidentData);
      if (kpiData) setOpsKpis(kpiData);
      if (intelData) setIntelSummary(intelData);
    } catch {
      // Keep existing alerts if backend is offline
    } finally {
      setAlertsLoading(false);
      setIncidentsLoading(false);
      setIntelLoading(false);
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
      .catch(() => {})
      .finally(() => {
        if (active) setMetricsLoading(false);
      });

    fetchContextRules()
      .then((data) => {
        if (active) setRules(data);
      })
      .catch(() => {});

    fetchPolicies()
      .then((data) => {
        if (active) setPolicies(data);
      })
      .catch(() => {});

    fetchDemoStatus()
      .then((data) => {
        if (active) setDemoStatus(data);
      })
      .catch(() => {});

    if (typeof window !== "undefined") {
      const params = new URLSearchParams(window.location.search);
      if (params.get("demo") === "1") {
        setDemoModalOpen(true);
      }
      if (/Mac|iPhone|iPad/i.test(navigator.platform || navigator.userAgent)) {
        setShortcutLabel("⌘K");
      }
    }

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

  useEffect(() => {
    function onKeyDown(e: KeyboardEvent) {
      if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === "k") {
        e.preventDefault();
        setPaletteOpen((v) => !v);
      } else if (e.key === "Escape") {
        setPaletteOpen(false);
      }
    }
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, []);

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
    setReinvestigateBanner(null);
    setViewArchivedFlag(false);
    setSelectedAlert(alert);
    setTriageResult(null);
    setActiveTab("investigation");
    void handleRunTriage(alert);
  }

  function handleViewArchived(alert: AlertInput) {
    setReinvestigateBanner(null);
    setViewArchivedFlag(true);
    setSelectedAlert(alert);
    setTriageResult(null);
    setActiveTab("investigation");
  }

  function handleReinvestigate(alert: AlertInput, archivedRunNumber: number) {
    setViewArchivedFlag(false);
    setReinvestigateBanner({
      alertId: alert.alert_id,
      runNumber: archivedRunNumber,
    });
    setSelectedAlert(alert);
    setTriageResult(null);
    setActiveTab("investigation");
    void refreshAlerts();
  }

  function handleAlertReviewUpdated(
    alertId: string,
    review_status: ReviewStatus,
    analyst_feedback: AnalystFeedback | null,
    reviewed_at: string | null
  ) {
    setAlerts((prev) =>
      prev.map((a) =>
        a.alert_id === alertId
          ? { ...a, review_status, analyst_feedback, reviewed_at }
          : a
      )
    );
    setSelectedAlert((prev) =>
      prev.alert_id === alertId
        ? { ...prev, review_status, analyst_feedback, reviewed_at }
        : prev
    );
    void refreshAlerts();
  }

  function handleOpenDemoModal() {
    fetchDemoStatus()
      .then(setDemoStatus)
      .catch(() => {});
    setDemoModalOpen(true);
  }

  const breadcrumbSuffix =
    activeTab === "queue"
      ? "Alert Queue"
      : activeTab === "incidents"
        ? "Correlated Incidents"
        : activeTab === "investigation"
          ? `Investigation / ${selectedAlert.alert_id}`
          : activeTab === "history"
            ? "Investigation History"
            : activeTab === "intel"
            ? "Threat Intel"
            : activeTab === "phishing"
              ? "Phishing Analyser"
              : activeTab === "playbooks"
              ? "Visual Playbooks"
              : activeTab === "policy"
                ? "Policy & Memory"
                : "Benchmark Metrics";

  return (
    <div className="flex min-h-screen flex-col bg-[#09090b] text-zinc-100 lg:flex-row">
      {/* Persistent Left Navigation Rail (~220px on desktop) */}
      <aside className="flex shrink-0 flex-col justify-between border-b border-zinc-800 bg-[#0c0e12] lg:sticky lg:top-0 lg:h-screen lg:w-[220px] lg:border-b-0 lg:border-r">
        <div>
          <div className="flex items-center justify-between border-b border-zinc-800 px-3.5 py-3">
            <div className="flex items-center gap-2">
              <div className="flex h-6 w-6 items-center justify-center rounded-[3px] border border-zinc-700 bg-[#14171d]">
                <Shield className="h-3.5 w-3.5 text-indigo-400" />
              </div>
              <div>
                <div className="text-xs font-semibold tracking-tight text-zinc-100">
                  SecAlertBench
                </div>
                <div className="font-mono text-[10px] text-zinc-500">SOC CONSOLE</div>
              </div>
            </div>
            <Link
              href="/"
              title="Back to SaaS Portal"
              className="rounded-[2px] p-1 text-zinc-500 hover:bg-zinc-800 hover:text-zinc-200"
            >
              <ArrowLeft className="h-3.5 w-3.5" />
            </Link>
          </div>

          <nav className="flex gap-0.5 overflow-x-auto py-2 lg:flex-col">
            {NAV_ITEMS.map((item) => {
              const Icon = item.icon;
              const isActive = activeTab === item.id;
              const badgeCount =
                item.id === "queue"
                  ? alerts.filter(
                      (a) =>
                        !["investigated", "resolved", "false_positive", "contained"].includes(
                          a.review_status || "open"
                        )
                    ).length
                  : item.id === "history"
                    ? alerts.filter((a) =>
                        ["investigated", "resolved", "false_positive", "contained"].includes(
                          a.review_status || "open"
                        )
                      ).length
                    : item.id === "incidents"
                      ? incidents.length
                      : item.id === "policy"
                        ? rules.filter((r) => r.enabled).length
                        : null;
              return (
                <button
                  key={item.id}
                  type="button"
                  onClick={() => setActiveTab(item.id)}
                  className={cn(
                    "flex items-center justify-between gap-2 whitespace-nowrap border-l-2 px-3 py-1.5 text-xs font-medium transition-colors duration-150 focus-visible:outline-none focus-visible:ring-1 focus-visible:ring-zinc-600",
                    isActive
                      ? "border-indigo-400 bg-[#14171d] text-zinc-100"
                      : "border-transparent text-zinc-400 hover:bg-[#14171d]/60 hover:text-zinc-200"
                  )}
                >
                  <span className="flex items-center gap-2">
                    <Icon
                      className={cn(
                        "h-3.5 w-3.5",
                        isActive ? "text-indigo-400" : "text-zinc-500"
                      )}
                    />
                    {item.label}
                  </span>
                  {badgeCount !== null && (
                    <span className="rounded-[2px] border border-zinc-800 bg-[#09090b] px-1.5 py-0.5 font-mono text-[10px] tabular-nums text-zinc-400">
                      {badgeCount}
                    </span>
                  )}
                </button>
              );
            })}
          </nav>
        </div>

        {/* Footer API Status */}
        <div className="hidden border-t border-zinc-800 px-3.5 py-2.5 lg:block">
          <div className="flex items-center justify-between gap-2 text-[11px]">
            <div className="flex items-center gap-2">
              <span
                className={cn(
                  "h-1.5 w-1.5 rounded-full",
                  apiStatus === "online"
                    ? "bg-emerald-400"
                    : apiStatus === "offline"
                      ? "bg-rose-400"
                      : "bg-amber-400"
                )}
              />
              <span className="font-mono text-zinc-400">
                {apiStatus === "online"
                  ? "API CONNECTED"
                  : apiStatus === "offline"
                    ? "API OFFLINE"
                    : "CONNECTING"}
              </span>
            </div>
            <Link
              href="/"
              className="font-mono text-[10px] text-zinc-500 hover:text-zinc-200"
            >
              PORTAL
            </Link>
          </div>
        </div>
      </aside>

      {/* Main Content Column */}
      <div className="flex min-w-0 flex-1 flex-col">
        {/* Slim Sticky Top Bar (44px) */}
        <header className="sticky top-0 z-20 flex h-11 items-center justify-between gap-3 border-b border-zinc-800 bg-[#09090b]/95 px-4 backdrop-blur">
          <div className="flex items-center gap-2 truncate font-mono text-xs">
            <span className="text-zinc-500">console</span>
            <span className="text-zinc-600">/</span>
            <span className="truncate font-medium text-zinc-100">{breadcrumbSuffix}</span>
          </div>

          <div className="flex items-center gap-1.5">
            <button
              type="button"
              onClick={handleOpenDemoModal}
              className="inline-flex h-7 items-center gap-1.5 rounded-[2px] border border-rose-500/40 bg-rose-500/15 px-2.5 text-xs font-medium text-rose-200 hover:bg-rose-500/25"
            >
              <Play className="h-3 w-3 fill-current" />
              <span className="hidden sm:inline">
                {demoStatus?.status === "running" ? "Demo Running..." : "Launch Demo"}
              </span>
            </button>

            <button
              type="button"
              onClick={() => setPaletteOpen(true)}
              className="hidden h-7 items-center gap-1.5 rounded-[2px] border border-zinc-800 bg-[#0f1115] px-2 font-mono text-[11px] text-zinc-400 hover:border-zinc-700 hover:text-zinc-200 sm:inline-flex"
            >
              {shortcutLabel}
            </button>

            <AutoIngestControl onBatchCompleted={() => void refreshAlerts()} />

            <button
              type="button"
              onClick={() => setAutoRefresh((v) => !v)}
              className={cn(
                "inline-flex h-7 items-center gap-1.5 rounded-[2px] border px-2.5 text-xs font-medium transition-colors duration-150",
                autoRefresh
                  ? "border-emerald-500/40 bg-emerald-500/10 text-emerald-300"
                  : "border-zinc-800 bg-[#0f1115] text-zinc-400 hover:text-zinc-200"
              )}
            >
              <span
                className={cn(
                  "h-1.5 w-1.5 rounded-full",
                  autoRefresh ? "animate-pulse bg-emerald-400" : "bg-zinc-600"
                )}
              />
              <span className="hidden font-mono text-[11px] sm:inline">Auto-refresh (5s)</span>
              <span className="font-mono text-[11px] sm:hidden">5s</span>
            </button>

            <button
              type="button"
              onClick={() => void refreshAlerts()}
              title="Refresh alerts"
              className="inline-flex h-7 w-7 items-center justify-center rounded-[2px] border border-zinc-800 bg-[#0f1115] text-zinc-400 transition-colors duration-150 hover:border-zinc-700 hover:text-zinc-200"
            >
              <RefreshCw className="h-3.5 w-3.5" />
            </button>
          </div>
        </header>

        {/* Inline Docked Demo Progress Banner (Zero Table Overlap) */}
        <DemoProgressDock
          status={demoStatus}
          onStatusChange={setDemoStatus}
          onStepCompleted={() => void refreshAlerts()}
          onViewIncident={() => {
            setActiveTab("incidents");
            void refreshAlerts();
          }}
          onOpenAlertById={(alertId) => {
            const found = alerts.find((a) => a.alert_id === alertId);
            if (found) {
              handleSelectAndInvestigate(found);
            } else {
              setActiveTab("queue");
              void refreshAlerts();
            }
          }}
          onDemoCleared={() => {
            setDemoStatus(null);
            void refreshAlerts();
          }}
        />

        <main className="mx-auto w-full max-w-[1440px] flex-1 p-4">
          {activeTab === "queue" && (
            <AlertQueueTab
              alerts={alerts}
              opsKpis={opsKpis}
              selectedAlertId={selectedAlert.alert_id}
              loading={alertsLoading}
              isLiveData={isLiveData}
              autoRefresh={autoRefresh}
              initialSearch={queueSearch}
              onSelectAndInvestigate={handleSelectAndInvestigate}
              onOpenHistoryTab={() => setActiveTab("history")}
              onAlertReviewUpdated={handleAlertReviewUpdated}
            />
          )}
          {activeTab === "incidents" && (
            <IncidentsTab
              incidents={incidents}
              loading={incidentsLoading}
              onSelectAndInvestigate={handleSelectAndInvestigate}
            />
          )}
          {activeTab === "investigation" && (
            <InvestigationViewTab
              alert={selectedAlert}
              triageResult={triageResult}
              loading={triageLoading}
              error={triageError}
              policies={policies}
              reinvestigateBanner={reinvestigateBanner}
              initialViewArchived={viewArchivedFlag}
              onRunTriage={(a) => {
                setViewArchivedFlag(false);
                void handleRunTriage(a);
              }}
              onAlertReviewUpdated={handleAlertReviewUpdated}
            />
          )}
          {activeTab === "history" && (
            <HistoryTab
              alerts={alerts}
              loading={alertsLoading}
              onViewArchived={handleViewArchived}
              onReinvestigate={handleReinvestigate}
              onAlertReviewUpdated={handleAlertReviewUpdated}
            />
          )}
          {activeTab === "intel" && (
            <ThreatIntelTab
              summary={intelSummary}
              loading={intelLoading}
              onFilterQueueByIp={(ip) => {
                setQueueSearch(ip);
                setActiveTab("queue");
              }}
            />
          )}
          {activeTab === "phishing" && (
            <PhishingAnalyserTab
              onAlertCreated={() => void refreshAlerts()}
              onEscalatedAlertOpen={(alert) => {
                setSelectedAlert(alert);
                setTriageResult(null);
                setViewArchivedFlag(false);
                setReinvestigateBanner(null);
                setActiveTab("investigation");
                void refreshAlerts();
              }}
            />
          )}
          {activeTab === "playbooks" && (
            <PlaybooksTab
              policies={policies}
              opsKpis={opsKpis}
              onPoliciesChange={setPolicies}
            />
          )}
          {activeTab === "metrics" && (
            <BenchmarkMetricsTab metrics={metrics} loading={metricsLoading} />
          )}
          {activeTab === "policy" && (
            <PolicyMemoryTab
              rules={rules}
              policies={policies}
              onRulesChange={setRules}
              onPoliciesChange={setPolicies}
            />
          )}
        </main>
      </div>

      <CommandPalette
        open={paletteOpen}
        onClose={() => setPaletteOpen(false)}
        alerts={alerts}
        incidents={incidents}
        activeAlert={selectedAlert}
        onNavigate={setActiveTab}
        onSelectAlert={handleSelectAndInvestigate}
        onRunTriageActive={() => {
          setActiveTab("investigation");
          void handleRunTriage(selectedAlert);
        }}
        onOpenDemoModal={handleOpenDemoModal}
      />

      <LaunchDemoModal
        open={demoModalOpen}
        onClose={() => setDemoModalOpen(false)}
        demoStatus={demoStatus}
        onDemoStarted={(next) => {
          setDemoStatus(next);
          setAutoRefresh(true);
          void refreshAlerts();
        }}
        onDemoReset={() => {
          setDemoStatus(null);
          void refreshAlerts();
        }}
      />
    </div>
  );
}

