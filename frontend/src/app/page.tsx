"use client";

import { useEffect, useState } from "react";

import { BenchmarkBand } from "@/components/landing/BenchmarkBand";
import { BentoFeatures } from "@/components/landing/BentoFeatures";
import { FaqAccordion } from "@/components/landing/FaqAccordion";
import { FreeCheckSection } from "@/components/landing/FreeCheckSection";
import { HeroSection } from "@/components/landing/HeroSection";
import { LandingFooter } from "@/components/landing/LandingFooter";
import { LandingNavbar } from "@/components/landing/LandingNavbar";
import { QuickStartSection } from "@/components/landing/QuickStartSection";
import { StackStrip } from "@/components/landing/StackStrip";
import { WorkflowTimeline } from "@/components/landing/WorkflowTimeline";
import { WorkspaceTour } from "@/components/landing/WorkspaceTour";
import {
  fetchHealth,
  fetchMetrics,
  fetchOpsKpis,
  type BenchmarkMetricsResponse,
  type OpsKPIs,
} from "@/lib/api";

export default function PortalPage() {
  const [apiOnline, setApiOnline] = useState<boolean | null>(null);
  const [metrics, setMetrics] = useState<BenchmarkMetricsResponse | null>(null);
  const [kpis, setKpis] = useState<OpsKPIs | null>(null);

  useEffect(() => {
    fetchHealth()
      .then(() => setApiOnline(true))
      .catch(() => setApiOnline(false));
    fetchMetrics().then(setMetrics).catch(() => {});
    fetchOpsKpis().then(setKpis).catch(() => {});
  }, []);

  return (
    <div className="min-h-screen bg-[#FAFAFA] text-zinc-900">
      <LandingNavbar />
      <main>
        <HeroSection apiOnline={apiOnline} metrics={metrics} kpis={kpis} />
        <StackStrip />
        <FreeCheckSection />
        <WorkspaceTour />
        <BentoFeatures />
        <WorkflowTimeline />
        <BenchmarkBand metrics={metrics} />
        <QuickStartSection />
        <FaqAccordion />
      </main>
      <LandingFooter />
    </div>
  );
}
