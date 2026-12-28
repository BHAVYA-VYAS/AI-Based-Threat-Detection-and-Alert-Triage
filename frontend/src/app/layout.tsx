import type { Metadata } from "next";
import { Inter, JetBrains_Mono } from "next/font/google";
import { Toaster } from "sonner";
import "./globals.css";

const inter = Inter({
  subsets: ["latin"],
  variable: "--font-inter",
  display: "swap",
});

const jetbrainsMono = JetBrains_Mono({
  subsets: ["latin"],
  variable: "--font-jetbrains-mono",
  display: "swap",
});

export const metadata: Metadata = {
  title: "SecAlertBench | Enterprise AI-SOC Console",
  description:
    "Evidence-grounded 3-stage AI Threat Detection, Threat Intel Enrichment & SOAR Alert Triage.",
};

export default function RootLayout({
  children,
}: Readonly<{
  children: React.ReactNode;
}>) {
  return (
    <html
      lang="en"
      className={`dark ${inter.variable} ${jetbrainsMono.variable}`}
    >
      <body className="min-h-screen bg-[#09090B] font-sans text-[#F4F4F5] antialiased selection:bg-indigo-500/30 selection:text-indigo-200">
        {children}
        <Toaster
          theme="dark"
          position="bottom-right"
          toastOptions={{
            style: {
              background: "#0F0F12",
              border: "1px solid rgba(255,255,255,0.1)",
              color: "#F4F4F5",
            },
          }}
        />
      </body>
    </html>
  );
}
