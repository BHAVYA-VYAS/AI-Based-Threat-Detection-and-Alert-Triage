/**
 * Pure client-side Phishing Email Parser & Heuristic Analyser.
 * Runs 100% in the browser with zero network requests.
 */

export type PhishingSeverity = "LOW" | "MEDIUM" | "HIGH" | "CRITICAL";
export type PhishingVerdict = "Likely Benign" | "Suspicious" | "Likely Phishing";
export type AuthStatus = "pass" | "fail" | "softfail" | "neutral" | "none" | "unknown";

export interface EmailAddressInfo {
  raw: string;
  displayName: string;
  email: string;
  domain: string;
}

export interface ExtractedIpHop {
  ip: string;
  classification: "public" | "private_reserved";
  note: string;
  headerLine: string;
}

export interface ExtractedUrl {
  defanged: string;
  domain: string;
  flags: string[];
}

export interface PhishingFinding {
  category: string;
  severity: PhishingSeverity;
  evidence: string;
  detail: string;
}

export interface PhishingMitreTag {
  technique_id: string;
  technique_name: string;
  tactic: string;
}

export interface PhishingAnalysisResult {
  score: number;
  severity: PhishingSeverity;
  verdict: PhishingVerdict;
  subject: string;
  date: string;
  messageId: string;
  from: EmailAddressInfo | null;
  replyTo: EmailAddressInfo | null;
  returnPath: EmailAddressInfo | null;
  auth: {
    spf: AuthStatus;
    dkim: AuthStatus;
    dmarc: AuthStatus;
  };
  ipHops: ExtractedIpHop[];
  primaryPublicIp: string | null;
  urls: ExtractedUrl[];
  attachments: string[];
  mitreTechniques: PhishingMitreTag[];
  findings: PhishingFinding[];
  falsePositiveChecks: string[];
  recommendedActions: string[];
  sanitizedHeaderSnippet: string;
  rawBodyPreview: string;
}

export const SAMPLE_PHISHING_EMAIL = `Return-Path: <bounce-991@mailer-alerts.example>
Received: from mail-relay.corp.internal (10.12.4.18) by mx1.sec-ops.example with ESMTPS; Mon, 29 Dec 2026 09:12:04 +0000
Received: from unknown-smtp.mailer-alerts.example (203.0.113.45) by mail-relay.corp.internal with ESMTP; Mon, 29 Dec 2026 09:11:58 +0000
Authentication-Results: mx1.sec-ops.example; spf=fail (sender IP is 203.0.113.45) smtp.mailfrom=mailer-alerts.example; dkim=fail; dmarc=fail
From: "Microsoft 365 Security Team" <security-alert@micros0ft-support.example>
Reply-To: <urgent-verify-desk@gmail.com>
Subject: [URGENT] Unusual sign-in detected — Verify MFA within 24 hours
Date: Mon, 29 Dec 2026 09:11:55 +0000
Message-ID: <99412-alert@micros0ft-support.example>

Attention User,

We detected an unauthorized sign-in attempt on your Microsoft 365 account. Your account suspension is scheduled within 24 hours unless you confirm your MFA credentials immediately.

Review activity and verify your password now:
https://login.micros0ft-support.example/auth/mfa-reset?user=target
Backup portal: http://203.0.113.45/portal/login.html

Please also inspect the attached security statement (Security_Notice_2026.html) if the link does not load.

IT Security Desk`;

const FREE_MAIL_DOMAINS = new Set([
  "gmail.com",
  "yahoo.com",
  "outlook.com",
  "hotmail.com",
  "proton.me",
  "protonmail.com",
  "icloud.com",
  "aol.com",
  "yandex.com",
  "mail.com",
]);

const BRAND_KEYWORDS: Record<string, string[]> = {
  microsoft: ["microsoft.com", "office.com", "live.com", "outlook.com"],
  paypal: ["paypal.com"],
  google: ["google.com", "accounts.google.com"],
  apple: ["apple.com", "icloud.com"],
  amazon: ["amazon.com"],
  docusign: ["docusign.com", "docusign.net"],
  dhl: ["dhl.com"],
  fedex: ["fedex.com"],
  okta: ["okta.com"],
  stripe: ["stripe.com"],
};

const SHORTENER_DOMAINS = new Set([
  "bit.ly",
  "tinyurl.com",
  "t.co",
  "rb.gy",
  "cutt.ly",
  "shorturl.at",
  "ow.ly",
  "is.gd",
  "goo.gl",
]);

const SUSPICIOUS_TLDS = new Set([
  "xyz",
  "top",
  "click",
  "work",
  "zip",
  "mov",
  "tk",
  "ml",
  "gq",
  "cf",
  "ru",
  "buzz",
  "support",
]);

const RISKY_EXT_RE = /\b[\w\-. ]+\.(zip|iso|html|htm|lnk|exe|js|docm|xlsm|scr|vbs|bat|ps1)\b/gi;

const URGENCY_PATTERNS: { label: string; re: RegExp; weight: number; becCat?: string }[] = [
  {
    label: "Account suspension / termination threat",
    re: /\b(account\s+suspensi|suspend(ed)?|terminat(e|ion)|locked\s+out|deactivat)/i,
    weight: 14,
  },
  {
    label: "Artificial deadline / urgency cue",
    re: /\b(within\s+\d+\s+hours?|\d+\s+hours?|24\s*h(ours?)?|48\s*h(ours?)?|immediately|urgent|asap|action\s+required|final\s+notice|before\s+close\s+of\s+business)\b/i,
    weight: 10,
    becCat: "urgency",
  },
  {
    label: "Credential / MFA verification prompt",
    re: /\b(verify\s+(your\s+)?(account|mfa|password|credentials)|confirm\s+(your\s+)?(mfa|identity|login)|password\s+reset|unusual\s+sign-?in)\b/i,
    weight: 14,
  },
  {
    label: "Financial / wire / payment pressure",
    re: /\b(wire\s+transfer|urgent\s+transfer|overdue\s+invoice|payment\s+failed|remittance|bank\s+details\s+updated|gift\s+cards?|ach\s+transfer)\b/i,
    weight: 12,
    becCat: "financial",
  },
  {
    label: "Secrecy / confidentiality pressure",
    re: /\b(do\s+not\s+discuss|don'?t\s+discuss|keep\s+(this\s+)?(confidential|quiet|between\s+us)|strictly\s+confidential|do\s+not\s+mention|bypass\s+normal)\b/i,
    weight: 10,
    becCat: "secrecy",
  },
  {
    label: "Channel isolation / unreachable phrasing",
    re: /\b(cannot\s+take\s+calls?|can'?t\s+take\s+calls?|in\s+a\s+meeting|unreachable|email\s+only|no\s+calls)\b/i,
    weight: 8,
    becCat: "isolation",
  },
];

function unfoldHeaders(headerBlock: string): string[] {
  const lines = headerBlock.split(/\r?\n/);
  const unfolded: string[] = [];
  for (const line of lines) {
    if (/^[ \t]+/.test(line) && unfolded.length > 0) {
      unfolded[unfolded.length - 1] += " " + line.trim();
    } else if (line.trim() !== "") {
      unfolded.push(line);
    }
  }
  return unfolded;
}

function parseEmailAddress(rawValue: string): EmailAddressInfo | null {
  const trimmed = rawValue.trim();
  if (!trimmed) return null;
  const angleMatch = trimmed.match(/^(.*?)\s*<([^<>\s]+@[^<>\s]+)>/);
  let displayName = "";
  let email = "";
  if (angleMatch) {
    displayName = angleMatch[1].replace(/^["']|["']$/g, "").trim();
    email = angleMatch[2].trim().toLowerCase();
  } else {
    const plainMatch = trimmed.match(/([a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,})/);
    if (!plainMatch) return null;
    email = plainMatch[1].toLowerCase();
  }
  const domain = email.split("@")[1] || "";
  return { raw: trimmed, displayName, email, domain };
}

function parseAuthStatus(authHeader: string, mechanism: "spf" | "dkim" | "dmarc"): AuthStatus {
  const re = new RegExp(`\\b${mechanism}\\s*=\\s*(pass|fail|softfail|neutral|none|temperror|permerror)`, "i");
  const m = authHeader.match(re);
  if (!m) return "unknown";
  const val = m[1].toLowerCase();
  if (val === "pass" || val === "fail" || val === "softfail" || val === "neutral" || val === "none") {
    return val;
  }
  return "fail";
}

function isPrivateOrReservedIp(ip: string): { isPrivate: boolean; note: string } {
  if (ip.includes(":")) {
    const lower = ip.toLowerCase();
    if (lower === "::1" || lower.startsWith("fe80:") || lower.startsWith("fc") || lower.startsWith("fd") || lower.startsWith("ff")) {
      return { isPrivate: true, note: "Private / loopback / link-local IPv6" };
    }
    return { isPrivate: false, note: "Public IPv6 candidate" };
  }

  const parts = ip.split(".").map(Number);
  if (parts.length !== 4 || parts.some((n) => Number.isNaN(n) || n < 0 || n > 255)) {
    return { isPrivate: true, note: "Invalid IPv4" };
  }
  const [a, b, c] = parts;
  if (a === 0 || a === 127) return { isPrivate: true, note: "Loopback / unspecified" };
  if (a === 10) return { isPrivate: true, note: "Private RFC1918 (10.0.0.0/8)" };
  if (a === 172 && b >= 16 && b <= 31) return { isPrivate: true, note: "Private RFC1918 (172.16.0.0/12)" };
  if (a === 192 && b === 168) return { isPrivate: true, note: "Private RFC1918 (192.168.0.0/16)" };
  if (a === 169 && b === 254) return { isPrivate: true, note: "Link-local (169.254.0.0/16)" };
  if (a === 100 && b >= 64 && b <= 127) return { isPrivate: true, note: "CGNAT (100.64.0.0/10)" };
  if (a >= 224) return { isPrivate: true, note: "Multicast / reserved" };
  if ((a === 192 && b === 0 && c === 2) || (a === 198 && b === 51 && c === 100) || (a === 203 && b === 0 && c === 113)) {
    return { isPrivate: true, note: "RFC 5737 documentation / test IP" };
  }
  return { isPrivate: false, note: "Public routable candidate" };
}

function extractReceivedIps(receivedHeaders: string[]): ExtractedIpHop[] {
  const hops: ExtractedIpHop[] = [];
  const seen = new Set<string>();
  const ipv4Re = /\b(\d{1,3}(?:\.\d{1,3}){3})\b/g;
  const ipv6Re = /\[([0-9a-fA-F:]{3,39})\]/g;

  for (const line of receivedHeaders) {
    const candidates: string[] = [];
    for (const m of line.matchAll(ipv4Re)) {
      candidates.push(m[1]);
    }
    for (const m of line.matchAll(ipv6Re)) {
      if (m[1].includes(":")) candidates.push(m[1]);
    }
    for (const ip of candidates) {
      if (seen.has(ip)) continue;
      seen.add(ip);
      const { isPrivate, note } = isPrivateOrReservedIp(ip);
      hops.push({
        ip,
        classification: isPrivate ? "private_reserved" : "public",
        note,
        headerLine: line.slice(0, 140),
      });
    }
  }
  return hops;
}

export function defangUrl(rawUrl: string): string {
  return rawUrl
    .replace(/^https:\/\//i, "hxxps://")
    .replace(/^http:\/\//i, "hxxp://")
    .replace(/\./g, "[.]");
}

function extractUrls(text: string): ExtractedUrl[] {
  const urlRe = /\bhttps?:\/\/[^\s<>"')\]]+/gi;
  const seen = new Set<string>();
  const results: ExtractedUrl[] = [];

  for (const match of text.matchAll(urlRe)) {
    const raw = match[0].replace(/[.,;:!?]+$/, "");
    const lower = raw.toLowerCase();
    if (seen.has(lower)) continue;
    seen.add(lower);

    let domain = "";
    let hasAtTrick = false;
    try {
      const parsed = new URL(raw);
      domain = parsed.hostname.toLowerCase();
      hasAtTrick = raw.includes("@") && raw.indexOf("@") < raw.indexOf(domain);
    } catch {
      const hostMatch = raw.match(/^https?:\/\/([^/:?#]+)/i);
      domain = (hostMatch?.[1] || "").toLowerCase();
    }

    const flags: string[] = [];
    if (/^\d{1,3}(\.\d{1,3}){3}$/.test(domain) || domain.startsWith("[")) {
      flags.push("IP-literal URL");
    }
    if (SHORTENER_DOMAINS.has(domain)) {
      flags.push("URL shortener");
    }
    if (domain.includes("xn--")) {
      flags.push("Punycode (IDN)");
    }
    if (hasAtTrick) {
      flags.push("@ credential trick");
    }
    const dotCount = (domain.match(/\./g) || []).length;
    if (dotCount >= 4) {
      flags.push("Excessive subdomains");
    }
    const tld = domain.split(".").pop() || "";
    if (SUSPICIOUS_TLDS.has(tld)) {
      flags.push(`Suspicious TLD (.${tld})`);
    }
    if (/[01]/.test(domain) && /(micros0ft|paypa1|g00gle|app1e|amaz0n|0kta)/i.test(domain)) {
      flags.push("Homoglyph/lookalike domain");
    }

    results.push({
      defanged: defangUrl(raw),
      domain: domain.replace(/\./g, "[.]"),
      flags,
    });
  }
  return results;
}

function hasLookalikeDomain(domain: string): boolean {
  if (!domain) return false;
  if (domain.includes("xn--")) return true;
  if (/(micros0ft|paypa1|g00gle|app1e|amaz0n|0kta|l0gin|secur1ty)/i.test(domain)) return true;
  if (/-(support|security|verify|login|billing|update)\./i.test(domain)) return true;
  return false;
}

export function analysePhishingEmail(rawInput: string): PhishingAnalysisResult {
  const normalized = rawInput.trim();
  const splitMatch = normalized.match(/\r?\n\r?\n/);
  const looksLikeHeaders = /^(from|received|return-path|subject|authentication-results|date|message-id):/im.test(
    normalized.slice(0, 1200)
  );

  const headerPart = looksLikeHeaders
    ? splitMatch && splitMatch.index !== undefined
      ? normalized.slice(0, splitMatch.index)
      : normalized
    : "";
  const bodyPart = looksLikeHeaders
    ? splitMatch && splitMatch.index !== undefined
      ? normalized.slice(splitMatch.index + splitMatch[0].length)
      : ""
    : normalized;

  const headerLines = headerPart ? unfoldHeaders(headerPart) : [];
  const headerMap = new Map<string, string[]>();
  for (const line of headerLines) {
    const colon = line.indexOf(":");
    if (colon <= 0) continue;
    const key = line.slice(0, colon).trim().toLowerCase();
    const val = line.slice(colon + 1).trim();
    const arr = headerMap.get(key) || [];
    arr.push(val);
    headerMap.set(key, arr);
  }

  const from = parseEmailAddress((headerMap.get("from") || [])[0] || "");
  const replyTo = parseEmailAddress((headerMap.get("reply-to") || [])[0] || "");
  const returnPath = parseEmailAddress((headerMap.get("return-path") || [])[0] || "");
  const subject = (headerMap.get("subject") || [])[0] || "";
  const date = (headerMap.get("date") || [])[0] || "";
  const messageId = (headerMap.get("message-id") || [])[0] || "";
  const authRaw = (headerMap.get("authentication-results") || []).join(" ; ");
  const auth = {
    spf: authRaw ? parseAuthStatus(authRaw, "spf") : ("unknown" as AuthStatus),
    dkim: authRaw ? parseAuthStatus(authRaw, "dkim") : ("unknown" as AuthStatus),
    dmarc: authRaw ? parseAuthStatus(authRaw, "dmarc") : ("unknown" as AuthStatus),
  };

  const receivedHeaders = headerMap.get("received") || [];
  const ipHops = extractReceivedIps(receivedHeaders);
  const publicHops = ipHops.filter((h) => h.classification === "public");
  // Earliest external hop is the last public hop in top-down Received order
  const primaryPublicIp =
    publicHops.length > 0 ? publicHops[publicHops.length - 1].ip : null;

  const urls = extractUrls(normalized);

  const attachmentSet = new Set<string>();
  for (const m of normalized.matchAll(RISKY_EXT_RE)) {
    attachmentSet.add(m[0].trim());
  }
  const attachments = Array.from(attachmentSet);

  const findings: PhishingFinding[] = [];
  let score = 0;

  // Authentication checks
  if (auth.spf === "fail" || auth.spf === "softfail") {
    score += auth.spf === "fail" ? 15 : 8;
    findings.push({
      category: "Authentication",
      severity: auth.spf === "fail" ? "HIGH" : "MEDIUM",
      evidence: `spf=${auth.spf}`,
      detail: "Sender IP is not authorized by the domain's SPF policy.",
    });
  }
  if (auth.dkim === "fail") {
    score += 12;
    findings.push({
      category: "Authentication",
      severity: "HIGH",
      evidence: "dkim=fail",
      detail: "DKIM cryptographic signature failed verification.",
    });
  }
  if (auth.dmarc === "fail") {
    score += 15;
    findings.push({
      category: "Authentication",
      severity: "HIGH",
      evidence: "dmarc=fail",
      detail: "DMARC alignment/policy check failed.",
    });
  }

  // Domain mismatch checks
  if (from && replyTo && from.domain && replyTo.domain && from.domain !== replyTo.domain) {
    const isFreemail = FREE_MAIL_DOMAINS.has(replyTo.domain);
    score += isFreemail ? 18 : 12;
    findings.push({
      category: "Header Spoofing",
      severity: isFreemail ? "HIGH" : "MEDIUM",
      evidence: `From: ${from.domain} vs Reply-To: ${replyTo.domain}`,
      detail: isFreemail
        ? "Reply-To routes responses to a public freemail provider."
        : "Reply-To domain differs from visible From domain.",
    });
  }
  if (from && returnPath && from.domain && returnPath.domain && from.domain !== returnPath.domain) {
    score += 10;
    findings.push({
      category: "Header Spoofing",
      severity: "MEDIUM",
      evidence: `From: ${from.domain} vs Return-Path: ${returnPath.domain}`,
      detail: "Envelope Return-Path domain does not match From header domain.",
    });
  }

  // Display-name brand spoofing & lookalikes
  if (from?.displayName) {
    const dnLower = from.displayName.toLowerCase();
    for (const [brand, officialDomains] of Object.entries(BRAND_KEYWORDS)) {
      if (dnLower.includes(brand) && !officialDomains.some((d) => from.domain === d || from.domain.endsWith(`.${d}`))) {
        score += 20;
        findings.push({
          category: "Brand Impersonation",
          severity: "CRITICAL",
          evidence: `Display "${from.displayName}" from ${from.domain}`,
          detail: `Display name references "${brand}" but sender domain is unverified.`,
        });
        break;
      }
    }
  }
  if (from?.domain && hasLookalikeDomain(from.domain)) {
    score += 16;
    findings.push({
      category: "Lookalike Domain",
      severity: "HIGH",
      evidence: from.domain,
      detail: "Sender domain contains homoglyph, punycode, or deceptive hyphenation.",
    });
  }

  // URL risk flags
  for (const u of urls) {
    if (u.flags.length > 0) {
      score += Math.min(20, u.flags.length * 8);
      findings.push({
        category: "Suspicious URL",
        severity: u.flags.some((f) => f.includes("IP-literal") || f.includes("Homoglyph") || f.includes("@"))
          ? "HIGH"
          : "MEDIUM",
        evidence: u.defanged.slice(0, 90),
        detail: `Flags: ${u.flags.join(", ")}`,
      });
    }
  }

  // Urgency / social engineering / BEC cues
  const matchedBecCats = new Set<string>();
  for (const pat of URGENCY_PATTERNS) {
    const m = `${subject}\n${bodyPart}`.match(pat.re);
    if (m) {
      score += pat.weight;
      if (pat.becCat) matchedBecCats.add(pat.becCat);
      findings.push({
        category: pat.becCat ? "BEC / Social Engineering" : "Social Engineering",
        severity: pat.weight >= 14 ? "HIGH" : "MEDIUM",
        evidence: m[0],
        detail: pat.label,
      });
    }
  }

  // Compound BEC heuristic when multiple BEC pressure dimensions co-occur
  if (matchedBecCats.size >= 3) {
    score += 12;
    findings.push({
      category: "BEC Pattern",
      severity: "HIGH",
      evidence: Array.from(matchedBecCats).join(" + "),
      detail:
        "Multiple Business Email Compromise cues co-occur (financial pressure, urgency, secrecy, or call avoidance).",
    });
  } else if (matchedBecCats.size === 2 && matchedBecCats.has("financial")) {
    score += 8;
    findings.push({
      category: "BEC Pattern",
      severity: "MEDIUM",
      evidence: Array.from(matchedBecCats).join(" + "),
      detail: "Financial request combined with secondary BEC pressure cue.",
    });
  }

  // Risky attachments
  if (attachments.length > 0) {
    score += 16;
    findings.push({
      category: "Risky Attachment",
      severity: "HIGH",
      evidence: attachments.join(", "),
      detail: "Message references executable, script, macro, or HTML smuggling file types.",
    });
  }

  score = Math.min(100, Math.max(0, score));
  const severity: PhishingSeverity =
    score >= 75 ? "CRITICAL" : score >= 55 ? "HIGH" : score >= 25 ? "MEDIUM" : "LOW";
  const verdict: PhishingVerdict =
    score >= 60 ? "Likely Phishing" : score >= 25 ? "Suspicious" : "Likely Benign";

  const mitreTechniques: PhishingMitreTag[] = [];
  if (attachments.length > 0) {
    mitreTechniques.push({
      technique_id: "T1566.001",
      technique_name: "Spearphishing Attachment",
      tactic: "Initial Access",
    });
  }
  if (urls.length > 0) {
    mitreTechniques.push({
      technique_id: "T1566.002",
      technique_name: "Spearphishing Link",
      tactic: "Initial Access",
    });
  }
  if (mitreTechniques.length === 0 && score >= 25) {
    mitreTechniques.push({
      technique_id: "T1566",
      technique_name: "Phishing",
      tactic: "Initial Access",
    });
  }

  const hasAuthIssue =
    auth.spf === "fail" ||
    auth.spf === "softfail" ||
    auth.dkim === "fail" ||
    auth.dmarc === "fail";
  const hasReplyMismatch = Boolean(
    from && replyTo && from.domain && replyTo.domain && from.domain !== replyTo.domain
  );
  const hasUrlFlags = urls.some((u) => u.flags.length > 0);
  const hasBec = matchedBecCats.size >= 2;

  const falsePositiveChecks: string[] = [];
  if (score === 0) {
    falsePositiveChecks.push(
      "No suspicious signals detected in pasted text. Include full RFC-5322 email headers (Received, SPF/DKIM/DMARC) if verifying sender authenticity."
    );
  } else {
    if (hasAuthIssue) {
      falsePositiveChecks.push(
        "Verify whether the sender uses a legitimate third-party ESP (e.g., SendGrid, Mailchimp) authorized via SPF include or forwarding."
      );
    }
    if (hasReplyMismatch) {
      falsePositiveChecks.push(
        "Confirm via out-of-band directory whether the Reply-To address belongs to an authorized vendor or shared helpdesk."
      );
    }
    if (hasBec) {
      falsePositiveChecks.push(
        "Verify any financial or wire request out-of-band via a known phone number before approving payment."
      );
    }
    if (hasUrlFlags || attachments.length > 0) {
      falsePositiveChecks.push(
        "Check if internal security awareness / phishing simulation campaigns match the Subject or Message-ID."
      );
    }
    if (falsePositiveChecks.length === 0) {
      falsePositiveChecks.push(
        "Review full email headers and confirm unexpected requests with the sender out-of-band."
      );
    }
  }

  const recommendedActions: string[] = [];
  if (score === 0) {
    recommendedActions.push(
      "No automated containment required based on pasted text alone."
    );
  } else if (score >= 55) {
    recommendedActions.push(
      "Quarantine message across user mailboxes and purge matching Message-ID."
    );
    if (urls.length > 0) {
      recommendedActions.push(
        "Block sender domain and defanged URLs at secure email gateway / web proxy."
      );
    }
    if (hasBec) {
      recommendedActions.push(
        "Alert finance/approvers immediately to halt any pending wire or payment changes."
      );
    } else {
      recommendedActions.push(
        "Check IdP sign-in logs for any clicks or token grants from affected recipients."
      );
    }
  } else {
    if (hasBec) {
      recommendedActions.push(
        "Confirm payment/transfer request out-of-band via known corporate phone number (do not reply to email)."
      );
    }
    if (!looksLikeHeaders) {
      recommendedActions.push(
        "Request full raw email headers (.eml) to verify SPF/DKIM/DMARC and originating IP."
      );
    } else {
      recommendedActions.push(
        "Monitor sender domain/IP and advise recipient not to act until verified."
      );
    }
  }

  const sanitizedHeaderSnippet = headerLines
    .filter((l) => /^(from|reply-to|return-path|subject|date|message-id|authentication-results|received):/i.test(l))
    .slice(0, 12)
    .join("\n")
    .slice(0, 1500);

  return {
    score,
    severity,
    verdict,
    subject: subject || "(No Subject)",
    date,
    messageId,
    from,
    replyTo,
    returnPath,
    auth,
    ipHops,
    primaryPublicIp,
    urls,
    attachments,
    mitreTechniques,
    findings,
    falsePositiveChecks,
    recommendedActions,
    sanitizedHeaderSnippet,
    rawBodyPreview: bodyPart.slice(0, 600),
  };
}

export function buildAiHandoffPrompt(
  result: PhishingAnalysisResult,
  includeBodyPreview = false
): string {
  const lines = [
    "Analyze this triaged phishing candidate and recommend containment:",
    `- Verdict: ${result.verdict} (${result.severity}, Score ${result.score}/100)`,
    `- Subject: ${result.subject}`,
    `- From: ${result.from?.raw || "unknown"}`,
    `- Reply-To: ${result.replyTo?.raw || "none"}`,
    `- Auth: SPF=${result.auth.spf}, DKIM=${result.auth.dkim}, DMARC=${result.auth.dmarc}`,
    `- Earliest Public IP: ${result.primaryPublicIp || "none"}`,
    `- Defanged URLs: ${result.urls.map((u) => u.defanged).join(", ") || "none"}`,
    `- Findings: ${result.findings.map((f) => `[${f.severity}] ${f.category}: ${f.evidence}`).join(" | ") || "none"}`,
  ];
  if (includeBodyPreview && result.rawBodyPreview) {
    lines.push(`- Body Excerpt (sanitized): ${result.rawBodyPreview}`);
  }
  return lines.join("\n");
}

export function buildIncidentNote(result: PhishingAnalysisResult): string {
  return [
    `[Phishing Triage Summary]`,
    `Verdict: ${result.verdict} | Severity: ${result.severity} | Score: ${result.score}/100`,
    `Subject: ${result.subject}`,
    `From: ${result.from?.email || "unknown"} | Reply-To: ${result.replyTo?.email || "none"}`,
    `Auth: SPF=${result.auth.spf.toUpperCase()} DKIM=${result.auth.dkim.toUpperCase()} DMARC=${result.auth.dmarc.toUpperCase()}`,
    `Public Hop IP: ${result.primaryPublicIp || "N/A"}`,
    `MITRE ATT&CK: ${result.mitreTechniques.map((m) => `${m.technique_id} (${m.technique_name})`).join(", ") || "None"}`,
    `Defanged URLs (${result.urls.length}): ${result.urls.map((u) => u.defanged).join(" ; ") || "None"}`,
    `Key Signals: ${result.findings.map((f) => `${f.category}: ${f.evidence}`).join(" ; ") || "None"}`,
  ].join("\n");
}

