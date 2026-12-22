/**
 * Typed API client wired to NEXT_PUBLIC_API_URL.
 * Defaults to http://localhost:8000 for local development.
 */

export type Severity = "low" | "medium" | "high" | "critical";
export type Verdict = "true_positive" | "false_positive" | "needs_review";

export interface AlertInput {
  alert_id: string;
  title: string;
  severity: Severity;
  source: string;
  timestamp?: string;
  raw_payload: Record<string, unknown>;
}

export interface CitedEvidence {
  field_path: string;
  quoted_value: string;
  rationale: string;
}

export interface TriageResponse {
  alert_id: string;
  verdict: Verdict;
  confidence: number;
  cited_evidence: CitedEvidence[];
  verification_passed: boolean;
  explanation: string;
  stage_metadata: Record<string, unknown>;
}

export interface HealthResponse {
  status: string;
  service: string;
  mode: string;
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

