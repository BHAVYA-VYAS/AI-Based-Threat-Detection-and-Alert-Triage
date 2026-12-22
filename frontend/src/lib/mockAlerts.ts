import type { AlertInput } from "./api";

/**
 * Sample SecAlertBench-style alerts for UI development before
 * the dataset loader / live ingestion queue is connected.
 */
export const SAMPLE_ALERTS: AlertInput[] = [
  {
    alert_id: "SEC-2026-0104",
    title: "Encoded PowerShell Execution via Parent Office Process",
    severity: "critical",
    source: "edr-crowdstrike",
    timestamp: "2026-12-22T18:12:04Z",
    raw_payload: {
      host: "FIN-WKS-042",
      user: "corp\\m.chen",
      parent_process: "WINWORD.EXE",
      command_line: "powershell.exe -NoP -NonI -W Hidden -EncodedCommand JABzAD0ATgBlAHcA...",
      dest_ip: "185.220.101.47",
    },
  },
  {
    alert_id: "SEC-2026-0105",
    title: "Repeated SSH Failed Logins from Internal CI Runner",
    severity: "low",
    source: "siem-wazuh",
    timestamp: "2026-12-22T18:15:30Z",
    raw_payload: {
      host: "BUILD-NODE-03",
      user: "ci-deployer",
      src_ip: "10.24.8.19",
      auth_method: "publickey",
      failed_attempts: 4,
    },
  },
  {
    alert_id: "SEC-2026-0106",
    title: "Unusual S3 Bucket Policy Modification Outside Change Window",
    severity: "high",
    source: "aws-cloudtrail",
    timestamp: "2026-12-22T18:19:51Z",
    raw_payload: {
      account_id: "849201948123",
      actor_arn: "arn:aws:iam::849201948123:role/temp-audit-role",
      event_name: "PutBucketPolicy",
      bucket: "prod-telemetry-archive",
      source_ip: "45.133.1.92",
    },
  },
];

