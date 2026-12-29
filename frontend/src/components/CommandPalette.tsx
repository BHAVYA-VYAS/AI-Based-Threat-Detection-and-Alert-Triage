"use client";

import { useEffect, useMemo, useState } from "react";
import {
  BarChart3,
  Brain,
  GitMerge,
  Globe,
  History,
  ListFilter,
  MailWarning,
  Microscope,
  Play,
  Search,
  Workflow,
} from "lucide-react";

import type { AlertInput, CorrelatedIncident } from "@/lib/api";

export type NavTabId =
  | "queue"
  | "incidents"
  | "investigation"
  | "history"
  | "intel"
  | "phishing"
  | "playbooks"
  | "metrics"
  | "policy";

interface CommandPaletteProps {
  open: boolean;
  onClose: () => void;
  alerts: AlertInput[];
  incidents: CorrelatedIncident[];
  activeAlert: AlertInput;
  onNavigate: (tab: NavTabId) => void;
  onSelectAlert: (alert: AlertInput) => void;
  onRunTriageActive: () => void;
  onOpenDemoModal?: () => void;
}

export function CommandPalette({
  open,
  onClose,
  alerts,
  incidents,
  activeAlert,
  onNavigate,
  onSelectAlert,
  onRunTriageActive,
  onOpenDemoModal,
}: CommandPaletteProps) {
  const [query, setQuery] = useState("");

  useEffect(() => {
    if (!open) setQuery("");
  }, [open]);

  const q = query.trim().toLowerCase();

  const matchingAlerts = useMemo(() => {
    if (!q) return alerts.slice(0, 4);
    return alerts
      .filter((a) => {
        const sip = String(a.raw_payload.sip || "").toLowerCase();
        const title = (a.display_title || a.title).toLowerCase();
        return (
          a.alert_id.toLowerCase().includes(q) ||
          title.includes(q) ||
          sip.includes(q)
        );
      })
      .slice(0, 5);
  }, [alerts, q]);

  const matchingIncidents = useMemo(() => {
    if (!q) return incidents.slice(0, 2);
    return incidents
      .filter(
        (inc) =>
          inc.incident_id.toLowerCase().includes(q) ||
          inc.sip.toLowerCase().includes(q)
      )
      .slice(0, 3);
  }, [incidents, q]);

  if (!open) return null;

  const allViews: { id: NavTabId; label: string; icon: typeof ListFilter }[] = [
    { id: "queue", label: "Go to Alert Queue", icon: ListFilter },
    { id: "incidents", label: "Go to Incidents", icon: GitMerge },
    { id: "investigation", label: "Go to Investigation View", icon: Microscope },
    { id: "intel", label: "Go to Threat Intel", icon: Globe },
    { id: "playbooks", label: "Go to Playbooks", icon: Workflow },
    { id: "metrics", label: "Go to Benchmark Metrics", icon: BarChart3 },
    { id: "policy", label: "Go to Policy & Memory", icon: Brain },
  ];
  const views = allViews.filter((v) => !q || v.label.toLowerCase().includes(q));

  return (
    <div
      className="fixed inset-0 z-50 flex items-start justify-center bg-black/70 px-4 pt-20 backdrop-blur-sm"
      onClick={onClose}
    >
      <div
        className="w-full max-w-xl overflow-hidden rounded-[3px] border border-zinc-700 bg-[#0f1115] "
        onClick={(e) => e.stopPropagation()}
      >
        <div className="flex items-center gap-2.5 border-b border-zinc-800 px-4 py-3">
          <Search className="h-4 w-4 text-[#71717A]" />
          <input
            autoFocus
            type="text"
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            placeholder="Jump to view, search alert ID, IP, incident, or run triage..."
            className="flex-1 bg-transparent text-sm text-[#F4F4F5] placeholder:text-[#71717A] focus:outline-none"
          />
          <kbd className="rounded border border-zinc-700 bg-[#09090b] px-1.5 py-0.5 font-mono text-[10px] text-[#71717A]">
            ESC
          </kbd>
        </div>

        <div className="max-h-[400px] overflow-y-auto p-2 text-xs">
          <button
            type="button"
            onClick={() => {
              onRunTriageActive();
              onClose();
            }}
            className="flex w-full items-center justify-between rounded-[2px] px-3 py-2 text-left text-[#F4F4F5] hover:bg-indigo-500/15"
          >
            <span className="flex items-center gap-2 font-medium">
              <Play className="h-3.5 w-3.5 text-indigo-300" />
              Run Triage on {activeAlert.alert_id}
            </span>
            <span className="font-mono text-[11px] text-[#71717A]">Action</span>
          </button>

          {onOpenDemoModal && (
            <button
              type="button"
              onClick={() => {
                onClose();
                onOpenDemoModal();
              }}
              className="flex w-full items-center justify-between rounded-[2px] px-3 py-2 text-left text-[#F4F4F5] hover:bg-rose-500/15"
            >
              <span className="flex items-center gap-2 font-medium">
                <Play className="h-3.5 w-3.5 text-rose-300" />
                Launch Interactive Demo
              </span>
              <span className="font-mono text-[11px] text-[#71717A]">Demo</span>
            </button>
          )}

          {views.length > 0 && (
            <div className="mt-2">
              <div className="px-3 py-1 text-[10px] font-semibold uppercase tracking-wider text-[#71717A]">
                Navigation
              </div>
              {views.map((v) => {
                const Icon = v.icon;
                return (
                  <button
                    key={v.id}
                    type="button"
                    onClick={() => {
                      onNavigate(v.id);
                      onClose();
                    }}
                    className="flex w-full items-center gap-2 rounded-[2px] px-3 py-2 text-left text-[#A1A1AA] hover:bg-white/[0.06] hover:text-[#F4F4F5]"
                  >
                    <Icon className="h-3.5 w-3.5" />
                    <span>{v.label}</span>
                  </button>
                );
              })}
            </div>
          )}

          {matchingAlerts.length > 0 && (
            <div className="mt-2">
              <div className="px-3 py-1 text-[10px] font-semibold uppercase tracking-wider text-[#71717A]">
                Alerts
              </div>
              {matchingAlerts.map((a) => (
                <button
                  key={a.alert_id}
                  type="button"
                  onClick={() => {
                    onSelectAlert(a);
                    onClose();
                  }}
                  className="flex w-full items-center justify-between gap-2 rounded-[2px] px-3 py-2 text-left hover:bg-white/[0.06]"
                >
                  <span className="truncate text-[#F4F4F5]">
                    <span className="mr-2 font-mono text-indigo-300">{a.alert_id}</span>
                    {a.display_title || a.title}
                  </span>
                  <span className="font-mono text-[10px] uppercase text-[#71717A]">
                    {a.severity}
                  </span>
                </button>
              ))}
            </div>
          )}

          {matchingIncidents.length > 0 && (
            <div className="mt-2">
              <div className="px-3 py-1 text-[10px] font-semibold uppercase tracking-wider text-[#71717A]">
                Incidents
              </div>
              {matchingIncidents.map((inc) => (
                <button
                  key={inc.incident_id}
                  type="button"
                  onClick={() => {
                    onNavigate("incidents");
                    onClose();
                  }}
                  className="flex w-full items-center justify-between rounded-[2px] px-3 py-2 text-left hover:bg-white/[0.06]"
                >
                  <span className="font-mono text-[#F4F4F5]">
                    {inc.incident_id} • {inc.sip}
                  </span>
                  <span className="text-[#71717A]">{inc.alert_count} alerts</span>
                </button>
              ))}
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
