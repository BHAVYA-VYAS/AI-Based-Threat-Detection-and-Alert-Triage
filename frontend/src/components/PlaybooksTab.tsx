"use client";

import { useState } from "react";
import {
  Bell,
  Bot,
  Cpu,
  FileText,
  Globe,
  Radio,
  ShieldBan,
  ShieldCheck,
  Sliders,
} from "lucide-react";
import { toast } from "sonner";

import {
  updatePolicies,
  type OpsKPIs,
  type SocPolicies,
} from "@/lib/api";
import { cn } from "@/lib/utils";

interface PlaybooksTabProps {
  policies: SocPolicies;
  opsKpis: OpsKPIs | null;
  onPoliciesChange: (policies: SocPolicies) => void;
}

type NodeId =
  | "trigger"
  | "stage1"
  | "intel"
  | "stage2"
  | "stage3"
  | "discord"
  | "block_ip"
  | "report";

interface PlaybookNode {
  id: NodeId;
  title: string;
  subtitle: string;
  icon: typeof Radio;
  tone: string;
}

const PIPELINE_NODES: PlaybookNode[] = [
  {
    id: "trigger",
    title: "Live / Honeypot Trigger",
    subtitle: "POST /api/ingest",
    icon: Radio,
    tone: "border-rose-500/35 text-rose-300",
  },
  {
    id: "stage1",
    title: "Stage 1 XGBoost",
    subtitle: "TF-IDF + OHE Pre-Filter",
    icon: Cpu,
    tone: "border-indigo-500/35 text-indigo-300",
  },
  {
    id: "intel",
    title: "AbuseIPDB Enrichment",
    subtitle: "SQLite Cached Lookup",
    icon: Globe,
    tone: "border-sky-500/35 text-sky-300",
  },
  {
    id: "stage2",
    title: "Stage 2 Gemini Analyst",
    subtitle: "Structured Citations",
    icon: Bot,
    tone: "border-indigo-500/35 text-indigo-300",
  },
  {
    id: "stage3",
    title: "Stage 3 Evidence Gate",
    subtitle: "Verifier + Abstention",
    icon: ShieldCheck,
    tone: "border-emerald-500/35 text-emerald-300",
  },
];

const ACTION_NODES: PlaybookNode[] = [
  {
    id: "discord",
    title: "Discord Embed",
    subtitle: "True Positive / Escalation",
    icon: Bell,
    tone: "border-indigo-500/35 text-indigo-300",
  },
  {
    id: "block_ip",
    title: "Block IP Proposal",
    subtitle: "Firewall / Blocklist",
    icon: ShieldBan,
    tone: "border-rose-500/35 text-rose-300",
  },
  {
    id: "report",
    title: "Markdown Report",
    subtitle: "OCSF / Forensic Brief",
    icon: FileText,
    tone: "border-emerald-500/35 text-emerald-300",
  },
];

export function PlaybooksTab({
  policies,
  opsKpis,
  onPoliciesChange,
}: PlaybooksTabProps) {
  const [selectedNode, setSelectedNode] = useState<NodeId>("stage3");

  async function handlePolicyUpdate(updates: Partial<SocPolicies>) {
    try {
      const updated = await updatePolicies(updates);
      onPoliciesChange(updated);
      toast.success("Playbook policy updated");
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "Failed to update policy");
    }
  }

  const allNodes = [...PIPELINE_NODES, ...ACTION_NODES];
  const activeMeta = allNodes.find((n) => n.id === selectedNode) || PIPELINE_NODES[0];

  return (
    <section className="grid gap-5 lg:grid-cols-12">
      {/* Torq-Inspired Horizontal Playbook Canvas */}
      <div className="space-y-5 rounded-xl border border-white/[0.08] bg-[#0F0F12] p-5 lg:col-span-8">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div>
            <h2 className="text-base font-semibold text-[#F4F4F5]">
              Autonomous Triage &amp; SOAR Playbook
            </h2>
            <p className="text-xs text-[#A1A1AA]">
              Click any node to inspect live execution stats and configure persisted SOAR guardrails.
            </p>
          </div>
          <span
            className={cn(
              "rounded-full border px-2.5 py-0.5 font-mono text-[11px] uppercase",
              policies.soar_mode === "active"
                ? "border-emerald-500/35 bg-emerald-500/10 text-emerald-300"
                : "border-amber-500/35 bg-amber-500/10 text-amber-300"
            )}
          >
            Mode: {policies.soar_mode.replace("_", " ")}
          </span>
        </div>

        {/* Main Horizontal Flow */}
        <div className="overflow-x-auto rounded-xl border border-white/[0.06] bg-[#0B0B0D] p-5">
          <div className="flex min-w-[720px] items-center gap-2">
            {PIPELINE_NODES.map((node, idx) => {
              const Icon = node.icon;
              const isSelected = selectedNode === node.id;
              return (
                <div key={node.id} className="flex items-center gap-2">
                  <button
                    type="button"
                    onClick={() => setSelectedNode(node.id)}
                    className={cn(
                      "w-36 rounded-xl border bg-[#0F0F12] p-3 text-left transition-all duration-150 hover:bg-[#141418]",
                      isSelected
                        ? "border-indigo-400 ring-1 ring-indigo-500/40"
                        : "border-white/[0.08]"
                    )}
                  >
                    <div className="flex items-center justify-between">
                      <Icon className={cn("h-4 w-4", node.tone.split(" ")[1])} />
                      <span className="h-1.5 w-1.5 rounded-full bg-emerald-400" />
                    </div>
                    <div className="mt-2 text-xs font-medium text-[#F4F4F5]">
                      {node.title}
                    </div>
                    <div className="mt-0.5 truncate font-mono text-[10px] text-[#71717A]">
                      {node.subtitle}
                    </div>
                  </button>
                  {idx < PIPELINE_NODES.length - 1 && (
                    <svg width="24" height="16" className="shrink-0 text-white/25">
                      <line
                        x1="0"
                        y1="8"
                        x2="18"
                        y2="8"
                        stroke="currentColor"
                        strokeWidth="1.5"
                      />
                      <polygon points="18,4 24,8 18,12" fill="currentColor" />
                    </svg>
                  )}
                </div>
              );
            })}
          </div>

          {/* Conditional Branch Strip */}
          <div className="mt-6 border-t border-dashed border-white/[0.08] pt-5">
            <div className="mb-3 flex flex-wrap items-center gap-2 font-mono text-[10px] uppercase text-[#71717A]">
              <span>Conditional Gate Branches:</span>
              <span className="rounded border border-rose-500/30 bg-rose-500/10 px-2 py-0.5 text-rose-300">
                True Positive
              </span>
              <span className="rounded border border-amber-500/30 bg-amber-500/10 px-2 py-0.5 text-amber-300">
                Human Escalation
              </span>
              <span className="rounded border border-emerald-500/30 bg-emerald-500/10 px-2 py-0.5 text-emerald-300">
                False Positive
              </span>
            </div>

            <div className="grid gap-3 sm:grid-cols-3">
              {ACTION_NODES.map((node) => {
                const Icon = node.icon;
                const isSelected = selectedNode === node.id;
                return (
                  <button
                    key={node.id}
                    type="button"
                    onClick={() => setSelectedNode(node.id)}
                    className={cn(
                      "rounded-xl border bg-[#0F0F12] p-3.5 text-left transition-all duration-150 hover:bg-[#141418]",
                      isSelected
                        ? "border-indigo-400 ring-1 ring-indigo-500/40"
                        : "border-white/[0.08]"
                    )}
                  >
                    <div className="flex items-center justify-between">
                      <Icon className={cn("h-4 w-4", node.tone.split(" ")[1])} />
                      <span className="font-mono text-[10px] text-[#71717A]">SOAR</span>
                    </div>
                    <div className="mt-2 text-xs font-medium text-[#F4F4F5]">
                      {node.title}
                    </div>
                    <div className="mt-0.5 font-mono text-[10px] text-[#71717A]">
                      {node.subtitle}
                    </div>
                  </button>
                );
              })}
            </div>
          </div>
        </div>
      </div>

      {/* Right-hand Node Inspector & Policy Drawer */}
      <div className="space-y-4 rounded-xl border border-white/[0.08] bg-[#0F0F12] p-5 lg:col-span-4">
        <div className="flex items-center gap-2 border-b border-white/[0.08] pb-3">
          <Sliders className="h-4 w-4 text-indigo-300" />
          <div>
            <div className="text-xs font-semibold text-[#F4F4F5]">
              {activeMeta.title}
            </div>
            <div className="font-mono text-[11px] text-[#71717A]">
              {activeMeta.subtitle}
            </div>
          </div>
        </div>

        <div className="grid grid-cols-2 gap-2.5 text-xs">
          <div className="rounded-lg border border-white/[0.06] bg-[#0B0B0D] p-3">
            <div className="text-[#71717A]">Live Alerts</div>
            <div className="mt-1 font-mono text-lg font-semibold tabular-nums text-[#F4F4F5]">
              {opsKpis?.total_live_alerts ?? 0}
            </div>
          </div>
          <div className="rounded-lg border border-white/[0.06] bg-[#0B0B0D] p-3">
            <div className="text-[#71717A]">Auto-Triaged</div>
            <div className="mt-1 font-mono text-lg font-semibold tabular-nums text-emerald-300">
              {opsKpis?.auto_triaged_pct !== null &&
              opsKpis?.auto_triaged_pct !== undefined
                ? `${opsKpis.auto_triaged_pct}%`
                : "—"}
            </div>
          </div>
        </div>

        <div className="space-y-3 text-xs">
          <div>
            <label className="block font-medium text-[#F4F4F5]">
              Auto-Notify Discord Threshold
            </label>
            <select
              value={policies.auto_notify_threshold}
              onChange={(e) =>
                void handlePolicyUpdate({
                  auto_notify_threshold: e.target.value as SocPolicies["auto_notify_threshold"],
                })
              }
              className="mt-1.5 w-full rounded-lg border border-white/[0.1] bg-[#0B0B0D] px-3 py-1.5 text-xs text-[#F4F4F5]"
            >
              <option value="true_positive_only">Verified True Positive Only</option>
              <option value="true_positive_and_escalation">
                True Positive + Human Escalation
              </option>
            </select>
          </div>

          <div className="flex items-center justify-between rounded-lg border border-white/[0.06] bg-[#0B0B0D] p-3">
            <span className="text-[#F4F4F5]">Human Approval Before Block IP</span>
            <button
              type="button"
              onClick={() =>
                void handlePolicyUpdate({
                  require_approval_block_ip:
                    policies.require_approval_block_ip === "true" ? "false" : "true",
                })
              }
              className={cn(
                "rounded-full border px-2.5 py-0.5 font-mono text-[10px] uppercase",
                policies.require_approval_block_ip === "true"
                  ? "border-amber-500/40 bg-amber-500/15 text-amber-300"
                  : "border-white/[0.1] bg-[#0F0F12] text-[#A1A1AA]"
              )}
            >
              {policies.require_approval_block_ip === "true" ? "ON" : "OFF"}
            </button>
          </div>

          <div>
            <label className="block font-medium text-[#F4F4F5]">SOAR Mode</label>
            <div className="mt-1.5 grid grid-cols-2 gap-2">
              {(["active", "dry_run"] as const).map((mode) => (
                <button
                  key={mode}
                  type="button"
                  onClick={() => void handlePolicyUpdate({ soar_mode: mode })}
                  className={cn(
                    "rounded-lg border px-3 py-1.5 font-mono text-xs uppercase",
                    policies.soar_mode === mode
                      ? "border-indigo-500/45 bg-indigo-500/15 text-indigo-200"
                      : "border-white/[0.08] bg-[#0B0B0D] text-[#71717A]"
                  )}
                >
                  {mode.replace("_", " ")}
                </button>
              ))}
            </div>
          </div>
        </div>
      </div>
    </section>
  );
}

