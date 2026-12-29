/**
 * Typed API client wired to NEXT_PUBLIC_API_URL.
 * Defaults to http://localhost:8000 for local development.
 */

export type Severity = "low" | "medium" | "high" | "critical";
export type Verdict =
  | "true_positive"
  | "false_positive"
  | "needs_human_review"
  | "human_escalation";
export type ReviewStatus =
  | "open"
  | "investigating"
  | "investigated"
  | "contained"
  | "resolved"
  | "false_positive";
export type AnalystFeedback = "confirmed_tp" | "overridden_fp";

export interface MitreTechnique {
  tactic: string;
  technique_id: string;
  technique_name: string;
  label: string;
}

export interface AlertProvenance {
  intel_feed_name?: string | null;
  intel_feed_url?: string | null;
  intel_fetched_at?: string | null;
  country_code?: string | null;
  isp?: string | null;
  domain?: string | null;
  usage_type?: string | null;
  total_reports?: number | null;
  last_reported_at?: string | null;
  raw_intel_json?: Record<string, unknown> | null;
}

export interface AlertInput {
  alert_id: string;
  title: string;
  display_title?: string | null;
  severity: Severity;
  source: string;
  timestamp?: string;
  is_live?: boolean;
  is_demo?: boolean;
  demo_run_id?: string | null;
  review_status?: ReviewStatus;
  analyst_feedback?: AnalystFeedback | null;
  reviewed_at?: string | null;
  mitre_techniques?: MitreTechnique[];
  investigation_run_count?: number;
  country_code?: string | null;
  provenance?: AlertProvenance | null;
  raw_payload: Record<string, unknown>;
}

export interface StageTimings {
  stage1_ms: number;
  intel_ms: number;
  llm_ms: number;
  verifier_ms: number;
  soar_ms: number;
  total_ms: number;
}

export interface CorrelatedIncident {
  incident_id: string;
  sip: string;
  severity: Severity;
  attack_stages: string[];
  targeted_uris?: string[];
  mitre_techniques?: MitreTechnique[];
  alert_count: number;
  first_seen: string;
  last_seen: string;
  combined_verdict: string;
  status: string;
  is_demo?: boolean;
  alerts: AlertInput[];
}

export interface OpsKPIs {
  total_live_alerts: number;
  open_incidents: number;
  total_incidents: number;
  avg_mttc_seconds: number | null;
  auto_triaged_pct: number | null;
}

export interface CopilotMessage {
  id: number;
  alert_id: string;
  role: "user" | "assistant";
  content: string;
  created_at: string;
}

export interface ContextRule {
  id: number;
  rule_text: string;
  enabled: boolean;
  created_at: string;
}

export interface SocPolicies {
  auto_notify_threshold: "true_positive_only" | "true_positive_and_escalation";
  require_approval_block_ip: "true" | "false";
  soar_mode: "active" | "dry_run";
}

export interface ThreatIntel {
  ip: string;
  is_private: boolean;
  abuse_confidence_score: number;
  source: "abuseipdb" | "local_intel" | "demo_intel";
  summary: string;
  country_code?: string | null;
  isp?: string | null;
  domain?: string | null;
  usage_type?: string | null;
  total_reports?: number | null;
  last_reported_at?: string | null;
  intel_fetched_at?: string | null;
  raw_intel_json?: Record<string, unknown> | null;
}

export type SOARActionType = "block_ip" | "send_webhook" | "escalate_ticket";

export interface SOARAuditEntry {
  timestamp: string;
  action: SOARActionType;
  status: string;
  alert_id: string;
  target: string;
  triggered_by: string;
  message: string;
}

export interface CitedEvidence {
  field: string;
  value: string;
  reason: string;
  verified: boolean;
}

export interface TriageResponse {
  alert_id: string;
  verdict: Verdict;
  confidence: number;
  cited_evidence: CitedEvidence[];
  verification_passed: boolean;
  verified_count: number;
  explanation: string;
  stage1_score: number;
  hallucinated_citations: CitedEvidence[];
  abstention_reason: string | null;
  pipeline_mode: string;
  threat_intel?: ThreatIntel | null;
  stage_timings?: StageTimings | null;
  stage_metadata: Record<string, unknown>;
}

export interface HealthResponse {
  status: string;
  service: string;
  stage1_model_loaded?: boolean;
  dataset_loaded?: boolean;
  gemini_configured?: boolean;
}

export interface Benchmark3StageResults {
  sample_size: number;
  timestamp: string;
  model_used: string;
  fallback_count?: number;
  stage1_only: {
    precision: number;
    recall: number;
    f1: number;
    fpr: number;
  };
  full_3_stage: {
    auto_triaged_count: number;
    abstention_rate: number;
    selective_accuracy: number;
    selective_f1: number;
    citation_verification_rate: number;
    hallucination_rate: number;
    avg_latency_ms: number;
  };
  abstention_breakdown: {
    hallucination: number;
    low_confidence: number;
    stage_disagreement: number;
  };
}

export interface BenchmarkMetricsResponse {
  available: boolean;
  detail?: string;
  model?: string;
  dataset?: string;
  total_records?: number;
  split?: {
    train: number;
    val: number;
    test: number;
    random_state: number;
  };
  class_distribution?: {
    false_positive_non_attack: number;
    true_positive_attack: number;
  };
  test_metrics?: {
    precision: number;
    recall: number;
    f1: number;
    false_positive_rate: number;
    roc_auc: number;
    confusion_matrix: {
      tn: number;
      fp: number;
      fn: number;
      tp: number;
    };
  };
  validation_f1?: number;
  trained_at?: string;
  benchmark_3stage?: Benchmark3StageResults | null;
}

const API_BASE_URL =
  process.env.NEXT_PUBLIC_API_URL?.replace(/\/$/, "") || "http://localhost:8000";

export async function fetchHealth(): Promise<HealthResponse> {
  const res = await fetch(`${API_BASE_URL}/health`, { cache: "no-store" });
  if (!res.ok) {
    throw new Error(`Health check failed (${res.status})`);
  }
  return res.json() as Promise<HealthResponse>;
}

export async function fetchAlerts(
  limit = 20,
  sampleLimit?: number
): Promise<AlertInput[]> {
  const qs =
    sampleLimit !== undefined
      ? `limit=${limit}&sample_limit=${sampleLimit}`
      : `limit=${limit}`;
  const res = await fetch(`${API_BASE_URL}/api/alerts?${qs}`, {
    cache: "no-store",
  });
  if (!res.ok) {
    throw new Error(`Failed to fetch alerts (${res.status})`);
  }
  return res.json() as Promise<AlertInput[]>;
}

export async function fetchMetrics(): Promise<BenchmarkMetricsResponse> {
  const res = await fetch(`${API_BASE_URL}/api/metrics`, { cache: "no-store" });
  if (!res.ok) {
    throw new Error(`Failed to fetch metrics (${res.status})`);
  }
  return res.json() as Promise<BenchmarkMetricsResponse>;
}

export async function triageAlert(alert: AlertInput): Promise<TriageResponse> {
  const res = await fetch(`${API_BASE_URL}/api/triage`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(alert),
  });
  if (!res.ok) {
    const detail = await res.text();
    throw new Error(`Triage request failed (${res.status}): ${detail}`);
  }
  return res.json() as Promise<TriageResponse>;
}

export async function executeSoarAction(payload: {
  action: SOARActionType;
  alert_id: string;
  sip?: string;
  title?: string;
  verdict?: string;
  stage1_score?: number;
  confidence?: number;
  threat_intel?: ThreatIntel | null;
  details?: string;
}): Promise<{ status: string; audit_entry: SOARAuditEntry; duration_ms?: number }> {
  const res = await fetch(`${API_BASE_URL}/api/soar/execute`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(payload),
  });
  if (!res.ok) {
    const detail = await res.text();
    throw new Error(`SOAR action failed (${res.status}): ${detail}`);
  }
  return res.json() as Promise<{
    status: string;
    audit_entry: SOARAuditEntry;
    duration_ms?: number;
  }>;
}

export async function fetchSoarLogs(
  limit = 15
): Promise<{ logs: SOARAuditEntry[]; blocklist: Array<{ ip: string; rule: string }> }> {
  const res = await fetch(`${API_BASE_URL}/api/soar/logs?limit=${limit}`, {
    cache: "no-store",
  });
  if (!res.ok) {
    throw new Error(`Failed to fetch SOAR logs (${res.status})`);
  }
  return res.json() as Promise<{
    logs: SOARAuditEntry[];
    blocklist: Array<{ ip: string; rule: string }>;
  }>;
}

export async function fetchIncidents(windowMinutes = 60): Promise<CorrelatedIncident[]> {
  const res = await fetch(
    `${API_BASE_URL}/api/incidents?window_minutes=${windowMinutes}`,
    { cache: "no-store" }
  );
  if (!res.ok) {
    throw new Error(`Failed to fetch incidents (${res.status})`);
  }
  return res.json() as Promise<CorrelatedIncident[]>;
}

export async function fetchOpsKpis(): Promise<OpsKPIs> {
  const res = await fetch(`${API_BASE_URL}/api/ops/kpis`, { cache: "no-store" });
  if (!res.ok) {
    throw new Error(`Failed to fetch ops KPIs (${res.status})`);
  }
  return res.json() as Promise<OpsKPIs>;
}

export async function updateAlertReview(
  alertId: string,
  payload: { review_status?: ReviewStatus; analyst_feedback?: AnalystFeedback }
): Promise<{
  status: string;
  alert_id: string;
  review_status: ReviewStatus;
  analyst_feedback: AnalystFeedback | null;
  reviewed_at: string | null;
}> {
  const res = await fetch(
    `${API_BASE_URL}/api/alerts/${encodeURIComponent(alertId)}/review`,
    {
      method: "PATCH",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload),
    }
  );
  if (!res.ok) {
    const detail = await res.text();
    throw new Error(`Failed to update review (${res.status}): ${detail}`);
  }
  return res.json();
}

export async function fetchCopilotHistory(
  alertId: string
): Promise<CopilotMessage[]> {
  const res = await fetch(
    `${API_BASE_URL}/api/alerts/${encodeURIComponent(alertId)}/ask`,
    { cache: "no-store" }
  );
  if (!res.ok) throw new Error(`Failed to fetch copilot history (${res.status})`);
  return res.json() as Promise<CopilotMessage[]>;
}

export async function askCopilot(
  alertId: string,
  question: string
): Promise<{ user: CopilotMessage; assistant: CopilotMessage }> {
  const res = await fetch(
    `${API_BASE_URL}/api/alerts/${encodeURIComponent(alertId)}/ask`,
    {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ question }),
    }
  );
  if (!res.ok) {
    const detail = await res.text();
    throw new Error(`Copilot request failed (${res.status}): ${detail}`);
  }
  return res.json();
}

export async function fetchContextRules(): Promise<ContextRule[]> {
  const res = await fetch(`${API_BASE_URL}/api/context-rules`, { cache: "no-store" });
  if (!res.ok) throw new Error(`Failed to fetch context rules (${res.status})`);
  return res.json() as Promise<ContextRule[]>;
}

export async function createContextRule(rule_text: string): Promise<ContextRule> {
  const res = await fetch(`${API_BASE_URL}/api/context-rules`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ rule_text }),
  });
  if (!res.ok) throw new Error(`Failed to create context rule (${res.status})`);
  return res.json() as Promise<ContextRule>;
}

export async function toggleContextRule(
  ruleId: number,
  enabled: boolean
): Promise<ContextRule> {
  const res = await fetch(`${API_BASE_URL}/api/context-rules/${ruleId}`, {
    method: "PATCH",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ enabled }),
  });
  if (!res.ok) throw new Error(`Failed to toggle context rule (${res.status})`);
  return res.json() as Promise<ContextRule>;
}

export async function deleteContextRule(ruleId: number): Promise<void> {
  const res = await fetch(`${API_BASE_URL}/api/context-rules/${ruleId}`, {
    method: "DELETE",
  });
  if (!res.ok) throw new Error(`Failed to delete context rule (${res.status})`);
}

export async function fetchPolicies(): Promise<SocPolicies> {
  const res = await fetch(`${API_BASE_URL}/api/policies`, { cache: "no-store" });
  if (!res.ok) throw new Error(`Failed to fetch policies (${res.status})`);
  return res.json() as Promise<SocPolicies>;
}

export async function updatePolicies(
  updates: Partial<SocPolicies>
): Promise<SocPolicies> {
  const res = await fetch(`${API_BASE_URL}/api/policies`, {
    method: "PATCH",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(updates),
  });
  if (!res.ok) throw new Error(`Failed to update policies (${res.status})`);
  return res.json() as Promise<SocPolicies>;
}

export interface FreeCheckResult {
  ip_intel: ThreatIntel | null;
  probe_match: {
    rule_name: string;
    attack_type: string;
    is_suspicious: boolean;
  };
  stage1_score: number | null;
  mitre_techniques: MitreTechnique[];
  risk_level: "low" | "medium" | "high";
}

export interface ThreatIntelSummary {
  total_live_alerts: number;
  unique_ips: number;
  blocked_ips_count: number;
  source_ips: Array<{
    ip: string;
    abuse_confidence_score: number;
    is_private: boolean;
    country_code?: string | null;
    isp?: string | null;
    domain?: string | null;
    usage_type?: string | null;
    total_reports?: number | null;
    last_reported_at?: string | null;
    intel_feed_name?: string | null;
    intel_feed_url?: string | null;
    source: string;
    summary: string;
    hit_count: number;
    last_seen: string;
    blocked: boolean;
  }>;
  country_breakdown?: Array<{ country_code: string; count: number }>;
  top_uris: Array<{ uri: string; count: number }>;
  top_rules: Array<{ rule: string; count: number }>;
  protocols: Array<{ proto: string; count: number }>;
}

export async function runFreeCheck(payload: {
  ip?: string;
  payload_or_url?: string;
}): Promise<FreeCheckResult> {
  const res = await fetch(`${API_BASE_URL}/api/free-check`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(payload),
  });
  if (!res.ok) {
    const detail = await res.text();
    throw new Error(`Free check failed (${res.status}): ${detail}`);
  }
  return res.json() as Promise<FreeCheckResult>;
}

export async function fetchThreatIntelSummary(): Promise<ThreatIntelSummary> {
  const res = await fetch(`${API_BASE_URL}/api/threat-intel/summary`, {
    cache: "no-store",
  });
  if (!res.ok) throw new Error(`Failed to fetch threat intel summary (${res.status})`);
  return res.json() as Promise<ThreatIntelSummary>;
}

export interface DemoScenario {
  id: "web_intrusion_campaign" | "noise_vs_threat" | "full_soc_showcase";
  title: string;
  subtitle: string;
  step_count: number;
  preview_labels: string[];
}

export interface DemoStepStatus {
  index: number;
  label: string;
  sip: string;
  status: "pending" | "running" | "completed" | "error";
  alert_id: string | null;
  verdict: string | null;
  mitre: string[];
  latency_ms: number | null;
  error: string | null;
}

export interface DemoStatusResponse {
  status: "idle" | "running" | "completed" | "stopped";
  run_id: string | null;
  scenario_id: string | null;
  notify_discord: boolean;
  current_step: number;
  total_steps: number;
  steps: DemoStepStatus[];
  primary_incident_id: string | null;
  started_at: string | null;
  finished_at: string | null;
  demo_alert_count?: number;
}

export async function fetchDemoScenarios(): Promise<DemoScenario[]> {
  const res = await fetch(`${API_BASE_URL}/api/demo/scenarios`, { cache: "no-store" });
  if (!res.ok) throw new Error(`Failed to fetch demo scenarios (${res.status})`);
  return res.json() as Promise<DemoScenario[]>;
}

export async function startDemoRun(payload: {
  scenario_id: DemoScenario["id"];
  interval_sec: number;
  notify_discord: boolean;
}): Promise<DemoStatusResponse> {
  const res = await fetch(`${API_BASE_URL}/api/demo/start`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(payload),
  });
  if (!res.ok) {
    const detail = await res.text();
    throw new Error(`Failed to start demo (${res.status}): ${detail}`);
  }
  return res.json() as Promise<DemoStatusResponse>;
}

export async function fetchDemoStatus(): Promise<DemoStatusResponse> {
  const res = await fetch(`${API_BASE_URL}/api/demo/status`, { cache: "no-store" });
  if (!res.ok) throw new Error(`Failed to fetch demo status (${res.status})`);
  return res.json() as Promise<DemoStatusResponse>;
}

export async function stopDemoRun(): Promise<DemoStatusResponse> {
  const res = await fetch(`${API_BASE_URL}/api/demo/stop`, { method: "POST" });
  if (!res.ok) throw new Error(`Failed to stop demo (${res.status})`);
  return res.json() as Promise<DemoStatusResponse>;
}

export async function resetDemoData(): Promise<{ status: string; removed_alerts: number }> {
  const res = await fetch(`${API_BASE_URL}/api/demo/reset`, { method: "DELETE" });
  if (!res.ok) throw new Error(`Failed to reset demo data (${res.status})`);
  return res.json();
}

export interface AutoIngestLastRunSummary {
  fetched_count: number;
  distinct_subnets: number;
  feeds_used: string[];
  skipped_dedup_count: number;
  ingested_count: number;
  created_ids: string[];
  failed_count: number;
}

export interface AutoIngestStatus {
  enabled: boolean;
  running_now: boolean;
  interval_seconds: number;
  batch_size: number;
  max_runs: number;
  runs_completed: number;
  daily_cap: number | null;
  ingested_last_24h: number;
  next_run_at: string | null;
  last_run_at: string | null;
  last_run_summary: AutoIngestLastRunSummary | null;
  last_error: string | null;
  stop_reason: string | null;
  discord_mode: "LIVE" | "DRY RUN";
}

export interface AutoIngestStartConfig {
  interval_seconds: number;
  batch_size: number;
  max_runs: number;
  daily_cap?: number | null;
  run_immediately?: boolean;
}

export async function fetchAutoIngestStatus(): Promise<AutoIngestStatus> {
  const res = await fetch(`${API_BASE_URL}/api/auto-ingest/status`, {
    cache: "no-store",
  });
  if (!res.ok) throw new Error(`Failed to fetch auto-ingest status (${res.status})`);
  return res.json() as Promise<AutoIngestStatus>;
}

export async function startAutoIngest(
  payload: AutoIngestStartConfig
): Promise<AutoIngestStatus> {
  const res = await fetch(`${API_BASE_URL}/api/auto-ingest/start`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(payload),
  });
  if (!res.ok) {
    const detail = await res.text();
    throw new Error(`Failed to start auto-ingest (${res.status}): ${detail}`);
  }
  return res.json() as Promise<AutoIngestStatus>;
}

export async function stopAutoIngest(): Promise<AutoIngestStatus> {
  const res = await fetch(`${API_BASE_URL}/api/auto-ingest/stop`, {
    method: "POST",
  });
  if (!res.ok) throw new Error(`Failed to stop auto-ingest (${res.status})`);
  return res.json() as Promise<AutoIngestStatus>;
}

export async function runAutoIngestNow(
  dailyCap?: number | null
): Promise<AutoIngestStatus> {
  const qs =
    dailyCap !== undefined && dailyCap !== null ? `?daily_cap=${dailyCap}` : "";
  const res = await fetch(`${API_BASE_URL}/api/auto-ingest/run-now${qs}`, {
    method: "POST",
  });
  if (!res.ok) {
    const detail = await res.text();
    throw new Error(`Failed to run auto-ingest batch (${res.status}): ${detail}`);
  }
  return res.json() as Promise<AutoIngestStatus>;
}

export interface InvestigationSnapshot {
  id: number;
  alert_id: string;
  run_number: number;
  status_outcome: string;
  analyst_note: string | null;
  verdict: string | null;
  severity: string | null;
  confidence: number | null;
  triage_snapshot: TriageResponse | null;
  provenance_snapshot: AlertProvenance | null;
  investigated_at: string | null;
  archived_at: string;
  archive_reason: string;
}

export interface InvestigationSnapshotsResponse {
  alert_id: string;
  run_count: number;
  snapshots: InvestigationSnapshot[];
}

export interface ReinvestigateResponse {
  status: string;
  alert_id: string;
  review_status: ReviewStatus;
  reviewed_at: string | null;
  archived_snapshot_count: number;
  latest_run_number: number;
}

export async function fetchAlertInvestigations(
  alertId: string
): Promise<InvestigationSnapshotsResponse> {
  const res = await fetch(
    `${API_BASE_URL}/api/alerts/${encodeURIComponent(alertId)}/investigations`,
    { cache: "no-store" }
  );
  if (!res.ok) throw new Error(`Failed to fetch past investigations (${res.status})`);
  return res.json() as Promise<InvestigationSnapshotsResponse>;
}

export async function reinvestigateAlert(
  alertId: string,
  analystNote?: string
): Promise<ReinvestigateResponse> {
  const res = await fetch(
    `${API_BASE_URL}/api/alerts/${encodeURIComponent(alertId)}/reinvestigate`,
    {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(analystNote ? { analyst_note: analystNote } : {}),
    }
  );
  if (!res.ok) {
    const detail = await res.text();
    throw new Error(`Failed to archive & reopen alert (${res.status}): ${detail}`);
  }
  return res.json() as Promise<ReinvestigateResponse>;
}

export interface PhishingEscalatePayload {
  subject: string;
  verdict: "Likely Benign" | "Suspicious" | "Likely Phishing";
  severity: Severity;
  score: number;
  source_ip?: string | null;
  from_email?: string | null;
  reply_to_email?: string | null;
  spf?: string | null;
  dkim?: string | null;
  dmarc?: string | null;
  defanged_urls: string[];
  findings: string[];
  mitre_techniques: { technique_id: string; technique_name: string; tactic: string }[];
  sanitized_header_snippet?: string | null;
}

export interface PhishingEscalateResponse {
  status: string;
  alert: AlertInput;
  enrichment_status: string;
  threat_intel: ThreatIntel;
}

export async function escalatePhishingAlert(
  payload: PhishingEscalatePayload
): Promise<PhishingEscalateResponse> {
  const res = await fetch(`${API_BASE_URL}/api/phishing/escalate`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(payload),
  });
  if (!res.ok) {
    const detail = await res.text();
    throw new Error(`Failed to escalate phishing alert (${res.status}): ${detail}`);
  }
  return res.json() as Promise<PhishingEscalateResponse>;
}
