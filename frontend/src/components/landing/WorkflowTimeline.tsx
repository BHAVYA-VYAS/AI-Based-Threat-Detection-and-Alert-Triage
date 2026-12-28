"use client";

const STEPS = [
  { num: "01", title: "Discover", desc: "Honeypot decoy & Nginx log tailing" },
  { num: "02", title: "Ingest", desc: "Authenticated SQLite alert pipeline" },
  { num: "03", title: "Triage", desc: "XGBoost + Gemini + Citation Gate" },
  { num: "04", title: "Graph", desc: "Entity correlation & MITRE ATT&CK" },
  { num: "05", title: "Playbook", desc: "Discord embeds, IP blocks & OCSF" },
  { num: "06", title: "Learn", desc: "Context rules & MTTC feedback" },
];

export function WorkflowTimeline() {
  return (
    <section className="border-t border-zinc-200 bg-[#FAFAFA] py-16">
      <div className="mx-auto max-w-6xl px-6">
        <div className="text-center">
          <h2 className="text-2xl font-bold tracking-tight text-zinc-950 sm:text-3xl">
            One Continuous Autonomous Pipeline
          </h2>
          <p className="mt-2 text-sm text-zinc-600">
            From raw perimeter HTTP capture to verified containment and analyst memory.
          </p>
        </div>

        <div className="relative mt-10">
          {/* Desktop horizontal connector line */}
          <div
            aria-hidden="true"
            className="absolute left-8 right-8 top-5 hidden h-px bg-zinc-300 lg:block"
          />
          <div className="relative grid gap-6 border-l border-zinc-300 pl-6 lg:grid-cols-6 lg:gap-4 lg:border-l-0 lg:pl-0">
            {STEPS.map((s) => (
              <div key={s.num} className="relative">
                <div className="mb-3 flex h-10 w-10 items-center justify-center rounded-full border border-zinc-300 bg-white font-mono text-xs font-bold text-rose-600 shadow-sm">
                  {s.num}
                </div>
                <h3 className="text-sm font-bold text-zinc-950">{s.title}</h3>
                <p className="mt-1 text-xs leading-relaxed text-zinc-600">{s.desc}</p>
              </div>
            ))}
          </div>
        </div>
      </div>
    </section>
  );
}

