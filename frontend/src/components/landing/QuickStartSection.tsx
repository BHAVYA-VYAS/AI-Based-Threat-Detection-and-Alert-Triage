"use client";

import { useState } from "react";
import { Check, Copy, ShieldAlert, Terminal } from "lucide-react";

type StartTab = "docker" | "local" | "honeypot";

const COMMANDS: Record<StartTab, { label: string; code: string }> = {
  docker: {
    label: "Docker Compose",
    code: `cp backend/.env.example backend/.env\ncp frontend/.env.example frontend/.env.local\ndocker compose up --build`,
  },
  local: {
    label: "Local Dev",
    code: `# Terminal 1: FastAPI backend\ncd backend && .venv/bin/uvicorn app.main:app --reload --port 8000\n\n# Terminal 2: Next.js frontend\ncd frontend && npm run dev`,
  },
  honeypot: {
    label: "Honeypot Sensor",
    code: `# Start isolated decoy sensor on localhost:8080\npython3 scripts/live_honeypot_sensor.py --host 127.0.0.1 --port 8080\n\n# Test harmless probe\ncurl -i "http://127.0.0.1:8080/wp-login.php?id=1%20UNION%20SELECT%201,2"`,
  },
};

export function QuickStartSection() {
  const [tab, setTab] = useState<StartTab>("docker");
  const [copied, setCopied] = useState(false);

  function handleCopy() {
    void navigator.clipboard?.writeText(COMMANDS[tab].code);
    setCopied(true);
    setTimeout(() => setCopied(false), 1800);
  }

  return (
    <section
      id="quick-start"
      className="border-b border-white/10 bg-[#09090B] py-16 text-[#F4F4F5]"
    >
      <div className="mx-auto max-w-4xl px-6">
        <div className="text-center">
          <span className="inline-flex items-center gap-1.5 text-xs font-semibold uppercase tracking-wider text-rose-400">
            <Terminal className="h-3.5 w-3.5" />
            Self-Hosted Deployment
          </span>
          <h2 className="mt-2 text-2xl font-bold tracking-tight text-white sm:text-3xl">
            Up and Running in 60 Seconds
          </h2>
        </div>

        <div className="mt-8 overflow-hidden rounded-2xl border border-white/10 bg-[#0F0F12]">
          <div className="flex flex-wrap items-center justify-between gap-2 border-b border-white/[0.08] bg-[#0B0B0D] px-4 py-2.5">
            <div className="flex gap-1.5">
              {(["docker", "local", "honeypot"] as StartTab[]).map((key) => (
                <button
                  key={key}
                  type="button"
                  onClick={() => setTab(key)}
                  className={`rounded-lg px-3 py-1 text-xs font-medium transition ${
                    tab === key
                      ? "bg-white/10 text-white"
                      : "text-[#71717A] hover:text-[#F4F4F5]"
                  }`}
                >
                  {COMMANDS[key].label}
                </button>
              ))}
            </div>

            <button
              type="button"
              onClick={handleCopy}
              className="inline-flex items-center gap-1.5 rounded-lg border border-white/10 bg-[#0F0F12] px-2.5 py-1 text-xs text-[#A1A1AA] hover:text-white"
            >
              {copied ? (
                <>
                  <Check className="h-3.5 w-3.5 text-emerald-400" />
                  <span className="text-emerald-300">Copied</span>
                </>
              ) : (
                <>
                  <Copy className="h-3.5 w-3.5" />
                  <span>Copy</span>
                </>
              )}
            </button>
          </div>

          <pre className="overflow-x-auto p-5 font-mono text-xs leading-relaxed text-indigo-200">
            {COMMANDS[tab].code}
          </pre>
        </div>

        <div className="mt-4 flex items-start gap-2.5 rounded-xl border border-amber-500/25 bg-amber-500/10 px-4 py-3 text-xs text-amber-200">
          <ShieldAlert className="mt-0.5 h-4 w-4 shrink-0 text-amber-400" />
          <span>
            Keep ports <code className="font-mono">3000</code> and{" "}
            <code className="font-mono">8000</code> bound to localhost or behind
            authentication, and never commit <code className="font-mono">.env</code>{" "}
            secrets.
          </span>
        </div>
      </div>
    </section>
  );
}

