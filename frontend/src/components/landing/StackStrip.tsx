"use client";

const STACK_ITEMS = [
  "XGBoost",
  "Gemini",
  "FastAPI",
  "Next.js",
  "AbuseIPDB",
  "Discord SOAR",
  "MITRE ATT&CK",
  "OCSF",
  "SQLite",
  "Docker",
];

export function StackStrip() {
  return (
    <section className="border-y border-zinc-200 bg-white py-5">
      <div className="mx-auto flex max-w-6xl flex-wrap items-center justify-center gap-2.5 px-6">
        <span className="mr-2 text-[11px] font-semibold uppercase tracking-wider text-zinc-400">
          Built With
        </span>
        {STACK_ITEMS.map((item) => (
          <span
            key={item}
            className="rounded-md border border-zinc-200 bg-zinc-50 px-2.5 py-1 font-mono text-[11px] font-medium text-zinc-700"
          >
            {item}
          </span>
        ))}
      </div>
    </section>
  );
}

