"use client";

import Link from "next/link";
import { useState } from "react";
import { ArrowRight, ExternalLink, Shield, X } from "lucide-react";

const GITHUB_URL =
  "https://github.com/BHAVYA-VYAS/AI-Based-Threat-Detection-and-Alert-Triage";

export function LandingNavbar() {
  const [bannerVisible, setBannerVisible] = useState(true);

  return (
    <>
      {bannerVisible && (
        <div className="relative flex items-center justify-center bg-rose-600 px-8 py-2 text-center text-xs font-medium text-white">
          <span>
            Open-Source AI SOC · Evidence-Grounded 3-Stage Triage on SecAlertBench
          </span>
          <a
            href="#free-check"
            className="ml-3 inline-flex items-center gap-1 rounded-full bg-white/15 px-2.5 py-0.5 font-semibold transition hover:bg-white/25"
          >
            Run Free Check
            <ArrowRight className="h-3 w-3" />
          </a>
          <button
            type="button"
            aria-label="Dismiss announcement"
            onClick={() => setBannerVisible(false)}
            className="absolute right-3 rounded p-0.5 text-white/80 hover:bg-white/15 hover:text-white"
          >
            <X className="h-3.5 w-3.5" />
          </button>
        </div>
      )}

      <header className="sticky top-0 z-30 border-b border-zinc-200/80 bg-white/85 backdrop-blur-md">
        <div className="mx-auto flex max-w-6xl items-center justify-between gap-4 px-6 py-3">
          <Link href="/" className="flex items-center gap-2.5">
            <div className="flex h-8 w-8 items-center justify-center rounded-lg bg-zinc-950 text-white">
              <Shield className="h-4 w-4 text-rose-400" />
            </div>
            <span className="text-sm font-bold tracking-tight text-zinc-950">
              SecAlertBench
            </span>
          </Link>

          <nav className="hidden items-center gap-6 text-xs font-medium text-zinc-600 lg:flex">
            <a href="#features" className="transition hover:text-zinc-950">
              Features
            </a>
            <a href="#tour" className="transition hover:text-zinc-950">
              Tour
            </a>
            <a href="#free-check" className="transition hover:text-zinc-950">
              Free Check
            </a>
            <a href="#benchmarks" className="transition hover:text-zinc-950">
              Benchmarks
            </a>
            <a href="#quick-start" className="transition hover:text-zinc-950">
              Quick Start
            </a>
          </nav>

          <div className="flex items-center gap-2">
            <a
              href={GITHUB_URL}
              target="_blank"
              rel="noreferrer"
              className="hidden items-center gap-1.5 rounded-lg px-2.5 py-1.5 text-xs font-medium text-zinc-600 transition hover:bg-zinc-100 hover:text-zinc-950 sm:inline-flex"
            >
              <ExternalLink className="h-3.5 w-3.5" />
              GitHub
            </a>
            <Link
              href="/console?demo=1"
              className="hidden rounded-lg border border-zinc-200 bg-white px-3 py-1.5 text-xs font-semibold text-zinc-800 transition hover:border-zinc-300 hover:bg-zinc-50 sm:inline-flex"
            >
              Launch Demo
            </Link>
            <Link
              href="/console"
              className="inline-flex items-center gap-1.5 rounded-lg bg-rose-600 px-3.5 py-1.5 text-xs font-semibold text-white shadow-sm transition hover:bg-rose-700"
            >
              Open Console
              <ArrowRight className="h-3.5 w-3.5" />
            </Link>
          </div>
        </div>
      </header>
    </>
  );
}
