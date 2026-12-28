"use client";

import { useState } from "react";
import { Brain, Plus, ShieldCheck, Trash2 } from "lucide-react";
import { toast } from "sonner";

import {
  createContextRule,
  deleteContextRule,
  toggleContextRule,
  updatePolicies,
  type ContextRule,
  type SocPolicies,
} from "@/lib/api";
import { cn } from "@/lib/utils";

interface PolicyMemoryTabProps {
  rules: ContextRule[];
  policies: SocPolicies;
  onRulesChange: (rules: ContextRule[]) => void;
  onPoliciesChange: (policies: SocPolicies) => void;
}

export function PolicyMemoryTab({
  rules,
  policies,
  onRulesChange,
  onPoliciesChange,
}: PolicyMemoryTabProps) {
  const [newRule, setNewRule] = useState("");
  const [busy, setBusy] = useState(false);

  async function handleAddRule(e: React.FormEvent) {
    e.preventDefault();
    const trimmed = newRule.trim();
    if (trimmed.length < 3) return;
    setBusy(true);
    try {
      const created = await createContextRule(trimmed);
      onRulesChange([created, ...rules]);
      setNewRule("");
      toast.success("Context rule saved to AI memory");
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "Failed to save rule");
    } finally {
      setBusy(false);
    }
  }

  async function handleToggleRule(rule: ContextRule) {
    try {
      const updated = await toggleContextRule(rule.id, !rule.enabled);
      onRulesChange(rules.map((r) => (r.id === rule.id ? updated : r)));
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "Failed to toggle rule");
    }
  }

  async function handleDeleteRule(ruleId: number) {
    try {
      await deleteContextRule(ruleId);
      onRulesChange(rules.filter((r) => r.id !== ruleId));
      toast.success("Context rule deleted");
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "Failed to delete rule");
    }
  }

  async function handlePolicyUpdate(updates: Partial<SocPolicies>) {
    try {
      const updated = await updatePolicies(updates);
      onPoliciesChange(updated);
      toast.success("Autonomy policy updated");
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "Failed to update policy");
    }
  }

  return (
    <section className="grid gap-5 lg:grid-cols-12">
      {/* Left: Teach the AI (Context Rules) */}
      <div className="space-y-4 rounded-xl border border-white/[0.08] bg-[#0F0F12] p-5 lg:col-span-7">
        <div className="flex items-center justify-between gap-2">
          <div>
            <h2 className="flex items-center gap-2 text-base font-semibold text-[#F4F4F5]">
              <Brain className="h-4 w-4 text-indigo-300" />
              Persistent Context Memory
            </h2>
            <p className="mt-0.5 text-xs text-[#A1A1AA]">
              Enabled rules are injected directly into Stage 2 Gemini Analyst prompts.
            </p>
          </div>
          <span className="rounded border border-white/[0.08] bg-[#0B0B0D] px-2.5 py-1 font-mono text-xs text-[#A1A1AA]">
            {rules.filter((r) => r.enabled).length} active
          </span>
        </div>

        <form onSubmit={(e) => void handleAddRule(e)} className="flex gap-2">
          <input
            type="text"
            value={newRule}
            onChange={(e) => setNewRule(e.target.value)}
            placeholder='e.g., "Ignore internal scanner IP 10.0.0.5" or "Treat /health 404 probes as benign"'
            className="flex-1 rounded-lg border border-white/[0.08] bg-[#0B0B0D] px-3 py-2 text-xs text-[#F4F4F5] placeholder:text-[#71717A] focus:border-indigo-500/50 focus:outline-none"
          />
          <button
            type="submit"
            disabled={busy || newRule.trim().length < 3}
            className="inline-flex items-center gap-1.5 rounded-lg bg-[#F4F4F5] px-3.5 py-2 text-xs font-semibold text-[#09090B] hover:bg-white disabled:opacity-50"
          >
            <Plus className="h-3.5 w-3.5" />
            Add Rule
          </button>
        </form>

        {rules.length === 0 ? (
          <div className="rounded-lg border border-dashed border-white/[0.1] bg-[#0B0B0D] p-6 text-center text-xs text-[#71717A]">
            No context rules added yet. Teach the AI your environment exceptions above.
          </div>
        ) : (
          <div className="divide-y divide-white/[0.06] rounded-lg border border-white/[0.08] bg-[#0B0B0D]">
            {rules.map((rule) => (
              <div
                key={rule.id}
                className="flex items-center justify-between gap-3 px-3.5 py-2.5 text-xs"
              >
                <div className="flex items-center gap-3">
                  <button
                    type="button"
                    onClick={() => void handleToggleRule(rule)}
                    className={cn(
                      "rounded-full border px-2 py-0.5 font-mono text-[10px] uppercase transition-colors duration-150",
                      rule.enabled
                        ? "border-emerald-500/35 bg-emerald-500/15 text-emerald-300"
                        : "border-white/[0.1] bg-[#0F0F12] text-[#71717A]"
                    )}
                  >
                    {rule.enabled ? "Active" : "Paused"}
                  </button>
                  <span
                    className={cn(
                      "text-[#F4F4F5]",
                      !rule.enabled && "text-[#71717A] line-through"
                    )}
                  >
                    {rule.rule_text}
                  </span>
                </div>
                <button
                  type="button"
                  onClick={() => void handleDeleteRule(rule.id)}
                  className="rounded p-1 text-[#71717A] hover:bg-white/[0.06] hover:text-rose-300"
                  title="Delete rule"
                >
                  <Trash2 className="h-3.5 w-3.5" />
                </button>
              </div>
            ))}
          </div>
        )}
      </div>

      {/* Right: Autonomy Policy Controls */}
      <div className="space-y-4 rounded-xl border border-white/[0.08] bg-[#0F0F12] p-5 lg:col-span-5">
        <div>
          <h2 className="flex items-center gap-2 text-base font-semibold text-[#F4F4F5]">
            <ShieldCheck className="h-4 w-4 text-emerald-300" />
            SOAR Autonomy Policies
          </h2>
          <p className="mt-0.5 text-xs text-[#A1A1AA]">
            Persisted guardrails controlling automated webhook and containment actions.
          </p>
        </div>

        <div className="space-y-4 text-xs">
          <div className="rounded-lg border border-white/[0.08] bg-[#0B0B0D] p-3.5">
            <label className="block font-medium text-[#F4F4F5]">
              Auto-Notify Discord Threshold
            </label>
            <p className="mt-0.5 text-[11px] text-[#71717A]">
              Which live ingested verdicts trigger automatic Discord/webhook alerts.
            </p>
            <select
              value={policies.auto_notify_threshold}
              onChange={(e) =>
                void handlePolicyUpdate({
                  auto_notify_threshold: e.target.value as SocPolicies["auto_notify_threshold"],
                })
              }
              className="mt-2.5 w-full rounded-lg border border-white/[0.1] bg-[#0F0F12] px-3 py-1.5 text-xs text-[#F4F4F5]"
            >
              <option value="true_positive_only">Verified True Positive Only</option>
              <option value="true_positive_and_escalation">
                True Positive + Human Escalation
              </option>
            </select>
          </div>

          <div className="rounded-lg border border-white/[0.08] bg-[#0B0B0D] p-3.5">
            <div className="flex items-center justify-between gap-2">
              <div>
                <div className="font-medium text-[#F4F4F5]">
                  Human Approval Before Block IP
                </div>
                <p className="mt-0.5 text-[11px] text-[#71717A]">
                  Require confirmation prompt before executing firewall IP blocks.
                </p>
              </div>
              <button
                type="button"
                onClick={() =>
                  void handlePolicyUpdate({
                    require_approval_block_ip:
                      policies.require_approval_block_ip === "true" ? "false" : "true",
                  })
                }
                className={cn(
                  "rounded-full border px-3 py-1 font-mono text-[11px] uppercase",
                  policies.require_approval_block_ip === "true"
                    ? "border-amber-500/40 bg-amber-500/15 text-amber-300"
                    : "border-white/[0.1] bg-[#0F0F12] text-[#A1A1AA]"
                )}
              >
                {policies.require_approval_block_ip === "true" ? "ON" : "OFF"}
              </button>
            </div>
          </div>

          <div className="rounded-lg border border-white/[0.08] bg-[#0B0B0D] p-3.5">
            <label className="block font-medium text-[#F4F4F5]">SOAR Execution Mode</label>
            <p className="mt-0.5 text-[11px] text-[#71717A]">
              Switch to Dry Run to log webhook actions locally without external POSTs.
            </p>
            <div className="mt-2.5 grid grid-cols-2 gap-2">
              {(["active", "dry_run"] as const).map((mode) => (
                <button
                  key={mode}
                  type="button"
                  onClick={() => void handlePolicyUpdate({ soar_mode: mode })}
                  className={cn(
                    "rounded-lg border px-3 py-1.5 font-mono text-xs uppercase transition-colors duration-150",
                    policies.soar_mode === mode
                      ? "border-indigo-500/45 bg-indigo-500/15 text-indigo-200"
                      : "border-white/[0.08] bg-[#0F0F12] text-[#71717A] hover:text-[#F4F4F5]"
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

