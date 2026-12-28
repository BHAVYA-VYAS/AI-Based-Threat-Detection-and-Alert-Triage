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

export interface AlertInput {
  alert_id: string;
  title: string;
  display_title?: string | null;
  severity: Severity;
  source: string;
  timestamp?: string;
  is_live?: boolean;
  raw_payload: Record<string, unknown>;
}

export interface ThreatIntel {
  ip: string;
  is_private: boolean;
  abuse_confidence_score: number;
  source: "abuseipdb" | "local_intel";
  summary: string;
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

export async function fetchAlerts(limit = 20): Promise<AlertInput[]> {
  const res = await fetch(`${API_BASE_URL}/api/alerts?limit=${limit}`, {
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
}): Promise<{ status: string; audit_entry: SOARAuditEntry }> {
  const res = await fetch(`${API_BASE_URL}/api/soar/execute`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(payload),
  });
  if (!res.ok) {
    const detail = await res.text();
    throw new Error(`SOAR action failed (${res.status}): ${detail}`);
  }
  return res.json() as Promise<{ status: string; audit_entry: SOARAuditEntry }>;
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
