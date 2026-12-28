"use client";

import { useMemo, useState } from "react";
import {
  ArrowUpDown,
  ExternalLink,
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

function getCountryName(code?: string | null): string {
  if (!code || code.length !== 2) return "Unknown";
  try {
    const dn = new Intl.DisplayNames(["en"], { type: "region" });
    return dn.of(code.toUpperCase()) || code.toUpperCase();
  } catch {
    return code.toUpperCase();
  }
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
        <div className="rounded-[3px] border border-zinc-800 bg-[#0f1115] p-4">
          <div className="flex items-center justify-between text-xs text-[#A1A1AA]">
            <span>Unique Source IPs</span>
            <Globe className="h-3.5 w-3.5 text-indigo-300" />
          </div>
          <div className="mt-2 font-mono text-2xl font-semibold tabular-nums text-[#F4F4F5]">
            {loading ? "—" : (summary?.unique_ips ?? 0)}
          </div>
        </div>

        <div className="rounded-[3px] border border-zinc-800 bg-[#0f1115] p-4">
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

        <div className="rounded-[3px] border border-zinc-800 bg-[#0f1115] p-4">
          <div className="flex items-center justify-between text-xs text-[#A1A1AA]">
            <span>Blocked IPs (SOAR)</span>
            <ShieldBan className="h-3.5 w-3.5 text-amber-400" />
          </div>
          <div className="mt-2 font-mono text-2xl font-semibold tabular-nums text-[#F4F4F5]">
            {loading ? "—" : (summary?.blocked_ips_count ?? 0)}
          </div>
        </div>

        <div className="rounded-[3px] border border-zinc-800 bg-[#0f1115] p-4">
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
      <div className="rounded-[3px] border border-zinc-800 bg-[#0f1115] p-5">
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
            className="rounded-[2px] border border-zinc-800 bg-[#09090b] px-3 py-2 font-mono text-xs text-[#F4F4F5] placeholder:text-[#71717A] focus:border-indigo-500/50 focus:outline-none md:col-span-4"
          />
          <input
            type="text"
            value={lookupPayload}
            onChange={(e) => setLookupPayload(e.target.value)}
            placeholder="Optional URI or payload (e.g., /wp-login.php?id=1 UNION SELECT 1,2)"
            className="rounded-[2px] border border-zinc-800 bg-[#09090b] px-3 py-2 font-mono text-xs text-[#F4F4F5] placeholder:text-[#71717A] focus:border-indigo-500/50 focus:outline-none md:col-span-6"
          />
          <button
            type="submit"
            disabled={lookupBusy}
            className="inline-flex items-center justify-center gap-1.5 rounded-[2px] bg-[#F4F4F5] px-4 py-2 text-xs font-semibold text-[#09090B] hover:bg-white disabled:opacity-50 md:col-span-2"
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
          <div className="mt-3.5 grid gap-3 rounded-[2px] border border-zinc-800 bg-[#09090b] p-3.5 text-xs sm:grid-cols-3">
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
                    className="rounded border border-zinc-800 bg-[#0f1115] px-1.5 py-0.5 text-[10px]"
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
        <div className="overflow-hidden rounded-[3px] border border-zinc-800 bg-[#0f1115] lg:col-span-7">
          <div className="flex items-center justify-between border-b border-zinc-800 px-4 py-3">
            <h3 className="text-xs font-semibold uppercase tracking-wider text-[#A1A1AA]">
              Source IP Reputation (Click IP to filter Queue)
            </h3>
            <button
              type="button"
              onClick={() => setSortBy((s) => (s === "score" ? "hits" : "score"))}
              className="inline-flex items-center gap-1 rounded border border-zinc-800 bg-[#09090b] px-2 py-1 text-[11px] text-[#A1A1AA] hover:text-[#F4F4F5]"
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
                <thead className="border-b border-zinc-800 bg-[#14171d] font-mono text-[10px] uppercase text-zinc-400">
                  <tr>
                    <th className="px-3 py-2">Source IP</th>
                    <th className="px-2 py-2">Country</th>
                    <th className="px-2 py-2">ISP</th>
                    <th className="px-2 py-2">Reports</th>
                    <th className="px-2 py-2">Score</th>
                    <th className="px-2 py-2">Hits</th>
                    <th className="px-2 py-2">Verify</th>
                    <th className="px-3 py-2 text-right">Last Seen</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-zinc-800/80">
                  {sortedIps.map((row) => {
                    const isVerifiablePublic =
                      !row.is_private &&
                      row.source !== "demo_intel" &&
                      row.ip !== "unknown" &&
                      row.ip !== "0.0.0.0";
                    const tooltip = [
                      row.domain ? `Domain: ${row.domain}` : null,
                      row.usage_type ? `Usage: ${row.usage_type}` : null,
                      row.last_reported_at
                        ? `Last Reported: ${row.last_reported_at}`
                        : null,
                    ]
                      .filter(Boolean)
                      .join(" | ");

                    return (
                      <tr
                        key={row.ip}
                        title={tooltip || undefined}
                        onClick={() => onFilterQueueByIp(row.ip)}
                        className="cursor-pointer hover:bg-[#14171d]"
                      >
                        <td className="px-3 py-2 font-mono text-[11px] tabular-nums text-zinc-100">
                          <div className="flex items-center gap-1.5">
                            <span>{row.ip}</span>
                            {row.blocked && (
                              <span className="rounded-[2px] border border-rose-500/40 bg-rose-500/15 px-1 py-0.5 text-[9px] text-rose-300">
                                BLOCKED
                              </span>
                            )}
                          </div>
                        </td>
                        <td className="px-2 py-2 font-mono text-[11px]">
                          {row.source === "abuseipdb" && row.country_code ? (
                            <span
                              title={`${getCountryName(row.country_code)}${row.isp ? ` · ${row.isp}` : ""}`}
                              className="rounded-[2px] border border-indigo-500/30 bg-indigo-500/10 px-1.5 py-0.5 text-[10px] text-indigo-200"
                            >
                              {row.country_code}
                            </span>
                          ) : row.source === "demo_intel" ? (
                            <span
                              title="RFC 5737 Documentation / Demo IP"
                              className="rounded-[2px] border border-zinc-700 bg-[#09090b] px-1.5 py-0.5 text-[10px] text-zinc-400"
                            >
                              DEMO
                            </span>
                          ) : (
                            <span className="text-zinc-500">
                              {row.is_private ? "LOCAL" : "—"}
                            </span>
                          )}
                        </td>
                        <td className="max-w-[140px] truncate px-2 py-2 font-mono text-[10px] text-zinc-400">
                          {row.source === "demo_intel" || row.is_private
                            ? "—"
                            : row.isp || "—"}
                        </td>
                        <td className="px-2 py-2 font-mono text-[11px] tabular-nums text-zinc-300">
                          {row.total_reports !== null && row.total_reports !== undefined
                            ? row.total_reports
                            : "—"}
                        </td>
                        <td className="px-2 py-2 font-mono tabular-nums">
                          <span
                            className={cn(
                              "rounded-[2px] px-1.5 py-0.5 text-[11px]",
                              row.abuse_confidence_score >= 50
                                ? "bg-rose-500/15 text-rose-300"
                                : "bg-emerald-500/10 text-emerald-300"
                            )}
                          >
                            {row.abuse_confidence_score}/100
                          </span>
                        </td>
                        <td className="px-2 py-2 font-mono text-[11px] tabular-nums text-zinc-300">
                          {row.hit_count}
                        </td>
                        <td className="px-2 py-2 font-mono text-[10px]">
                          {isVerifiablePublic ? (
                            <a
                              href={`https://www.abuseipdb.com/check/${encodeURIComponent(row.ip)}`}
                              target="_blank"
                              rel="noopener noreferrer"
                              onClick={(e) => e.stopPropagation()}
                              className="inline-flex items-center gap-1 rounded-[2px] border border-zinc-700 bg-[#09090b] px-1.5 py-0.5 text-indigo-300 hover:border-indigo-500/50 hover:text-indigo-200"
                            >
                              Verify
                              <ExternalLink className="h-2.5 w-2.5" />
                            </a>
                          ) : (
                            <span className="text-zinc-600">—</span>
                          )}
                        </td>
                        <td className="px-3 py-2 text-right font-mono text-[11px] tabular-nums text-zinc-500">
                          {formatTimestamp(row.last_seen)}
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          )}
        </div>

        <div className="space-y-4 lg:col-span-5">
          {/* Global Attacker Origins */}
          <div className="rounded-[3px] border border-zinc-800 bg-[#0f1115] p-4">
            <h3 className="font-mono text-[11px] font-semibold uppercase tracking-wider text-zinc-400">
              Global Attacker Origins (AbuseIPDB)
            </h3>
            {!summary?.country_breakdown || summary.country_breakdown.length === 0 ? (
              <p className="mt-3 font-mono text-[11px] text-zinc-500">
                No AbuseIPDB-enriched public IPs yet. Demo RFC 5737 &amp; local IPs are
                excluded.
              </p>
            ) : (
              <div className="mt-3 space-y-2.5">
                {(() => {
                  const totalCountryHits = summary.country_breakdown.reduce(
                    (acc, c) => acc + c.count,
                    0
                  );
                  return summary.country_breakdown.map((c) => {
                    const pct =
                      totalCountryHits > 0
                        ? Math.round((c.count / totalCountryHits) * 100)
                        : 0;
                    return (
                      <div key={c.country_code} className="space-y-1 text-xs">
                        <div className="flex items-center justify-between gap-2 font-mono text-[11px]">
                          <span className="text-zinc-200">
                            {c.country_code}{" "}
                            <span className="text-zinc-500">
                              ({getCountryName(c.country_code)})
                            </span>
                          </span>
                          <span className="tabular-nums text-zinc-400">
                            {c.count} ({pct}%)
                          </span>
                        </div>
                        <div className="h-1.5 w-full overflow-hidden rounded-[2px] bg-zinc-800">
                          <div
                            className="h-full bg-rose-500"
                            style={{ width: `${pct}%` }}
                          />
                        </div>
                      </div>
                    );
                  });
                })()}
              </div>
            )}
          </div>

          {/* Top Attacked Endpoints */}
          <div className="rounded-[3px] border border-zinc-800 bg-[#0f1115] p-4">
            <h3 className="font-mono text-[11px] font-semibold uppercase tracking-wider text-zinc-400">
              Top Attacked Endpoints
            </h3>
            {!summary || summary.top_uris.length === 0 ? (
              <p className="mt-3 text-xs text-zinc-500">No targeted endpoints recorded yet.</p>
            ) : (
              <div className="mt-3 space-y-2.5">
                {summary.top_uris.map((item) => (
                  <div key={item.uri} className="space-y-1 text-xs">
                    <div className="flex items-center justify-between gap-2">
                      <span className="truncate font-mono text-[11px] text-zinc-200">
                        {item.uri}
                      </span>
                      <span className="font-mono text-[11px] tabular-nums text-zinc-400">
                        {item.count}
                      </span>
                    </div>
                    <div className="h-1.5 w-full overflow-hidden rounded-[2px] bg-zinc-800">
                      <div
                        className="h-full bg-indigo-500"
                        style={{ width: `${(item.count / maxUriCount) * 100}%` }}
                      />
                    </div>
                  </div>
                ))}
              </div>
            )}
          </div>
        </div>
      </div>
    </section>
  );
}

