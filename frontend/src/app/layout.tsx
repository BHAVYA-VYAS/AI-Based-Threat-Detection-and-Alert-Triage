import type { Metadata } from "next";
import "./globals.css";

export const metadata: Metadata = {
  title: "SecAlertBench Triage | Evidence-Grounded SOC",
  description:
    "Open-source, evidence-grounded AI Threat Detection & Alert Triage powered by SecAlertBench.",
};

export default function RootLayout({
  children,
}: Readonly<{
  children: React.ReactNode;
}>) {
  return (
    <html lang="en" className="dark">
      <body className="min-h-screen bg-surface-950 text-slate-100 antialiased">
        {children}
      </body>
    </html>
  );
}

