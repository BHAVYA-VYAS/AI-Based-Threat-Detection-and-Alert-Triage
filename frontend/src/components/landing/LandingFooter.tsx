"use client";

import Link from "next/link";
import { ExternalLink, Shield } from "lucide-react";

const GITHUB_URL =
  "https://github.com/BHAVYA-VYAS/AI-Based-Threat-Detection-and-Alert-Triage";

export function LandingFooter() {
  return (
    <footer className="border-t border-zinc-200 bg-zinc-50 py-12 text-xs text-zinc-600">
      <div className="mx-auto grid max-w-6xl gap-8 px-6 sm:grid-cols-2 lg:grid-cols-4">
        <div className="space-y-3">
          <div className="flex items-center gap-2">
            <div className="flex h-7 w-7 items-center justify-center rounded-lg bg-zinc-950 text-white">
              <Shield className="h-3.5 w-3.5 text-rose-400" />
            </div>
            <span className="text-sm font-bold text-zinc-950">SecAlertBench</span>
          </div>
          <p className="leading-relaxed text-zinc-500">
            Open-source, evidence-grounded AI threat detection &amp; alert triage built
            for reproducible SOC workflows.
          </p>
          <a
            href={GITHUB_URL}
            target="_blank"
            rel="noreferrer"
            className="inline-flex items-center gap-1.5 font-medium text-zinc-800 hover:text-rose-600"
          >
            <ExternalLink className="h-3.5 w-3.5" />
            GitHub Repository
          </a>
        </div>

        <div className="space-y-2">
          <div className="font-semibold text-zinc-950">Portal</div>
          <ul className="space-y-1.5">
            <li>
              <a href="#features" className="hover:text-zinc-950">
                Features
              </a>
            </li>
            <li>
              <a href="#tour" className="hover:text-zinc-950">
                Workspace Tour
              </a>
            </li>
            <li>
              <a href="#free-check" className="hover:text-zinc-950">
                Free IP &amp; Payload Check
              </a>
            </li>
            <li>
              <a href="#benchmarks" className="hover:text-zinc-950">
                Benchmarks
              </a>
            </li>
          </ul>
        </div>

        <div className="space-y-2">
          <div className="font-semibold text-zinc-950">Console</div>
          <ul className="space-y-1.5">
            <li>
              <Link href="/console" className="hover:text-zinc-950">
                Open SOC Console
              </Link>
            </li>
            <li>
              <Link href="/console?demo=1" className="hover:text-zinc-950">
                Launch Interactive Demo
              </Link>
            </li>
            <li>
              <a href="#quick-start" className="hover:text-zinc-950">
                Docker Quick Start
              </a>
            </li>
          </ul>
        </div>

        <div className="space-y-2">
          <div className="font-semibold text-zinc-950">Architecture &amp; Safety</div>
          <p className="leading-relaxed text-zinc-500">
            Zero-execution payload handling, deterministic Stage 3 citation gating,
            RFC 5737 demo isolation, and local SQLite persistence.
          </p>
        </div>
      </div>
    </footer>
  );
}
