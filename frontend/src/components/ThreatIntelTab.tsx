"use client";

import { useMemo, useState } from "react";
import {
  ArrowUpDown,
  Globe,
  Loader2,
  Radar,
  Search,
  ShieldAlert,
  ShieldBan,
} from "lucide-react";
import { toast } from "sonner";

import {
  runFreeCheck,
  type FreeCheckResult,
  type ThreatIntelSummary,
} from "@/lib/api";
import { cn, formatTimestamp } from "@/lib/utils";

interface ThreatIntelTabProps {
  summary: ThreatIntelSummary | null;
  loading: boolean;
  onFilterQueueByIp: (ip: string) => void;
}

export function ThreatIntelTab({
  summary,
  loading,
  onFilterQueueByIp,
}: ThreatIntelTabProps) {
  const [sortBy, setSortBy] = useState<"score" | "hits">("score");
  const [lookupIp, setLookupIp] = useState("");
  const [lookupPayload, setLookupPayload] = useState("");
  const [lookupBusy, setLookupBusy] = useState(false);
  const [lookupResult, setLookupResult] = useState<FreeCheckResult | null>(null);

  const sortedIps = useMemo(() => {
    const list = summary?.source_ips ? [...summary.source_ips] : [];
    return list.sort((a, b) =>
      sortBy === "score"
        ? b.abuse_confidence_score - a.abuse_confidence_score
        : b.hit_count - a.hit_count
    );
  }, [sortBy, summary]);

  const maxUriCount = useMemo(() => {
    const counts = summary?.top_uris.map((u) => u.count) ?? [1];
    return Math.max(1, ...counts);
  }, [summary]);

  async function handleIocLookup(e: React.FormEvent) {
    e.preventDefault();
    if (!lookupIp.trim() && !lookupPayload.trim()) return;
    setLookupBusy(true);
    try {
      const res = await runFreeCheck({
        ip: lookupIp.trim() || undefined,
        payload_or_url: lookupPayload.trim() || undefined,
      });
      setLookupResult(res);
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "IOC lookup failed");
    } finally {
      setLookupBusy(false);
    }
  }

  return (
    <section className="space-y-5">
      {/* KPI Strip */}
      <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
        <div className="rounded-xl border border-white/[0.08] bg-[#0F0F12] p-4">
          <div className="flex items-center justify-between text-xs text-[#A1A1AA]">
            <span>Unique Source IPs</span>
            <Globe className="h-3.5 w-3.5 text-indigo-300" />
          </div>
          <div className="mt-2 font-mono text-2xl font-semibold tabular-nums text-[#F4F4F5]">
            {loading ? "—" : (summary?.unique_ips ?? 0)}
          </div>
        </div>

        <div className="rounded-xl border border-white/[0.08] bg-[#0F0F12] p-4">
          <div className="flex items-center justify-between text-xs text-[#A1A1AA]">
            <span>High-Risk IPs (≥50)</span>
            <ShieldAlert className="h-3.5 w-3.5 text-rose-400" />
          </div>
          <div className="mt-2 font-mono text-2xl font-semibold tabular-nums text-rose-300">
            {loading
              ? "—"
              : sortedIps.filter((i) => i.abuse_confidence_score >= 50).length}
          </div>
        </div>

        <div className="rounded-xl border border-white/[0.08] bg-[#0F0F12] p-4">
          <div className="flex items-center justify-between text-xs text-[#A1A1AA]">
            <span>Blocked IPs (SOAR)</span>
            <ShieldBan className="h-3.5 w-3.5 text-amber-400" />
          </div>
          <div className="mt-2 font-mono text-2xl font-semibold tabular-nums text-[#F4F4F5]">
            {loading ? "—" : (summary?.blocked_ips_count ?? 0)}
          </div>
        </div>

        <div className="rounded-xl border border-white/[0.08] bg-[#0F0F12] p-4">
          <div className="flex items-center justify-between text-xs text-[#A1A1AA]">
            <span>Persisted Live Events</span>
            <Radar className="h-3.5 w-3.5 text-emerald-400" />
          </div>
          <div className="mt-2 font-mono text-2xl font-semibold tabular-nums text-[#F4F4F5]">
            {loading ? "—" : (summary?.total_live_alerts ?? 0)}
          </div>
        </div>
      </div>

      {/* Interactive IOC Lookup Bar */}
      <div className="rounded-xl border border-white/[0.08] bg-[#0F0F12] p-5">
        <h3 className="text-xs font-semibold uppercase tracking-wider text-[#A1A1AA]">
          On-Demand IOC &amp; Payload Lookup (Zero DB Pollution)
        </h3>
        <form
          onSubmit={(e) => void handleIocLookup(e)}
          className="mt-3 grid gap-2.5 md:grid-cols-12"
        >
          <input
            type="text"
            value={lookupIp}
            onChange={(e) => setLookupIp(e.target.value)}
            placeholder="Source IP (e.g., 204.215.41.40)"
            className="rounded-lg border border-white/[0.08] bg-[#0B0B0D] px-3 py-2 font-mono text-xs text-[#F4F4F5] placeholder:text-[#71717A] focus:border-indigo-500/50 focus:outline-none md:col-span-4"
          />
          <input
            type="text"
            value={lookupPayload}
            onChange={(e) => setLookupPayload(e.target.value)}
            placeholder="Optional URI or payload (e.g., /wp-login.php?id=1 UNION SELECT 1,2)"
            className="rounded-lg border border-white/[0.08] bg-[#0B0B0D] px-3 py-2 font-mono text-xs text-[#F4F4F5] placeholder:text-[#71717A] focus:border-indigo-500/50 focus:outline-none md:col-span-6"
          />
          <button
            type="submit"
            disabled={lookupBusy}
            className="inline-flex items-center justify-center gap-1.5 rounded-lg bg-[#F4F4F5] px-4 py-2 text-xs font-semibold text-[#09090B] hover:bg-white disabled:opacity-50 md:col-span-2"
          >
            {lookupBusy ? (
              <Loader2 className="h-3.5 w-3.5 animate-spin" />
            ) : (
              <Search className="h-3.5 w-3.5" />
            )}
            Check IOC
          </button>
        </form>

        {lookupResult && (
          <div className="mt-3.5 grid gap-3 rounded-lg border border-white/[0.08] bg-[#0B0B0D] p-3.5 text-xs sm:grid-cols-3">
            <div>
              <div className="text-[#71717A]">Risk &amp; Rule Match</div>
              <div className="mt-1 flex items-center gap-2">
                <span
                  className={cn(
                    "rounded-full border px-2 py-0.5 font-mono text-[10px] uppercase",
                    lookupResult.risk_level === "high"
                      ? "border-rose-500/40 bg-rose-500/15 text-rose-300"
                      : lookupResult.risk_level === "medium"
                        ? "border-amber-500/40 bg-amber-500/15 text-amber-300"
                        : "border-emerald-500/40 bg-emerald-500/10 text-emerald-300"
                  )}
                >
                  {lookupResult.risk_level}
                </span>
                <span className="font-medium text-[#F4F4F5]">
                  {lookupResult.probe_match.rule_name}
                </span>
              </div>
            </div>
            <div>
              <div className="text-[#71717A]">IP Intelligence</div>
              <div className="mt-1 text-[#A1A1AA]">
                {lookupResult.ip_intel?.summary || "No IP provided"}
              </div>
            </div>
            <div>
              <div className="text-[#71717A]">Stage 1 &amp; MITRE</div>
              <div className="mt-1 flex flex-wrap items-center gap-1.5 font-mono text-[11px] text-indigo-300">
                {lookupResult.stage1_score !== null && (
                  <span>XGBoost: {(lookupResult.stage1_score * 100).toFixed(1)}%</span>
                )}
                {lookupResult.mitre_techniques.map((m) => (
                  <span
                    key={m.technique_id}
                    className="rounded border border-white/[0.08] bg-[#0F0F12] px-1.5 py-0.5 text-[10px]"
                  >
                    {m.technique_id}
                  </span>
                ))}
              </div>
            </div>
          </div>
        )}
      </div>

      {/* Main Grid: Source IP Table + Top Targeted Endpoints */}
      <div className="grid gap-5 lg:grid-cols-12">
        <div className="overflow-hidden rounded-xl border border-white/[0.08] bg-[#0F0F12] lg:col-span-7">
          <div className="flex items-center justify-between border-b border-white/[0.08] px-4 py-3">
            <h3 className="text-xs font-semibold uppercase tracking-wider text-[#A1A1AA]">
              Source IP Reputation (Click IP to filter Queue)
            </h3>
            <button
              type="button"
              onClick={() => setSortBy((s) => (s === "score" ? "hits" : "score"))}
              className="inline-flex items-center gap-1 rounded border border-white/[0.08] bg-[#0B0B0D] px-2 py-1 text-[11px] text-[#A1A1AA] hover:text-[#F4F4F5]"
            >
              <ArrowUpDown className="h-3 w-3" />
              Sort: {sortBy === "score" ? "Abuse Score" : "Hits"}
            </button>
          </div>

          {sortedIps.length === 0 ? (
            <div className="p-8 text-center text-xs text-[#71717A]">
              No live source IPs persisted yet. Launch Demo or send traffic to port 8080.
            </div>
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full text-left text-xs">
                <thead className="border-b border-white/[0.08] bg-[#0B0B0D] text-[10px] uppercase text-[#71717A]">
                  <tr>
                    <th className="px-4 py-2.5">Source IP</th>
                    <th className="px-3 py-2.5">Score</th>
                    <th className="px-3 py-2.5">Hits</th>
                    <th className="px-3 py-2.5">Intel Source</th>
                    <th className="px-4 py-2.5 text-right">Last Seen</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-white/[0.06]">
                  {sortedIps.map((row) => (
                    <tr
                      key={row.ip}
                      onClick={() => onFilterQueueByIp(row.ip)}
                      className="cursor-pointer hover:bg-[#141418]"
                    >
                      <td className="px-4 py-2.5 font-mono text-[#F4F4F5]">
                        <div className="flex items-center gap-2">
                          <span>{row.ip}</span>
                          {row.blocked && (
                            <span className="rounded border border-rose-500/40 bg-rose-500/15 px-1.5 py-0.5 text-[10px] text-rose-300">
                              BLOCKED
                            </span>
                          )}
                        </div>
                      </td>
                      <td className="px-3 py-2.5 font-mono tabular-nums">
                        <span
                          className={cn(
                            "rounded px-1.5 py-0.5",
                            row.abuse_confidence_score >= 50
                              ? "bg-rose-500/15 text-rose-300"
                              : "bg-emerald-500/10 text-emerald-300"
                          )}
                        >
                          {row.abuse_confidence_score}/100
                        </span>
                      </td>
                      <td className="px-3 py-2.5 font-mono tabular-nums text-[#A1A1AA]">
                        {row.hit_count}
                      </td>
                      <td className="px-3 py-2.5 font-mono text-[#71717A]">
                        {row.source}
                      </td>
                      <td className="px-4 py-2.5 text-right font-mono text-[11px] text-[#71717A]">
                        {formatTimestamp(row.last_seen)}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </div>

        <div className="rounded-xl border border-white/[0.08] bg-[#0F0F12] p-5 lg:col-span-5">
          <h3 className="text-xs font-semibold uppercase tracking-wider text-[#A1A1AA]">
            Top Attacked Endpoints
          </h3>
          {!summary || summary.top_uris.length === 0 ? (
            <p className="mt-4 text-xs text-[#71717A]">No targeted endpoints recorded yet.</p>
          ) : (
            <div className="mt-4 space-y-3">
              {summary.top_uris.map((item) => (
                <div key={item.uri} className="space-y-1 text-xs">
                  <div className="flex items-center justify-between gap-2">
                    <span className="truncate font-mono text-[#F4F4F5]">{item.uri}</span>
                    <span className="font-mono tabular-nums text-[#A1A1AA]">
                      {item.count}
                    </span>
                  </div>
                  <div className="h-1.5 w-full overflow-hidden rounded-full bg-white/[0.06]">
                    <div
                      className="h-full rounded-full bg-indigo-500"
                      style={{ width: `${(item.count / maxUriCount) * 100}%` }}
                    />
                  </div>
                </div>
              ))}
            </div>
          )}
        </div>
      </div>
    </section>
  );
}

