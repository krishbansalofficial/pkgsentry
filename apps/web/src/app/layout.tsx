import type { Metadata } from "next";
import { Geist, Geist_Mono } from "next/font/google";
import { Nav } from "@/components/nav";
import "./globals.css";

const sans = Geist({ variable: "--font-sans", subsets: ["latin"] });
const mono = Geist_Mono({ variable: "--font-geist-mono", subsets: ["latin"] });

export const metadata: Metadata = {
  title: { default: "PkgSentry — realtime malware detection for npm & PyPI", template: "%s · PkgSentry" },
  description: "Every new npm and PyPI release, statically analyzed in a sandbox and scored by an ML model within minutes.",
};

export default function RootLayout({ children }: Readonly<{ children: React.ReactNode }>) {
  return (
    <html lang="en" className="dark">
      <body className={`${sans.variable} ${mono.variable} min-h-screen bg-zinc-950 text-zinc-100 antialiased`}>
        <a
          href="#main"
          className="sr-only focus:not-sr-only focus:absolute focus:left-2 focus:top-2 focus:z-50 focus:bg-white focus:px-2 focus:text-black"
        >
          Skip to content
        </a>
        <Nav />
        <main id="main" className="mx-auto max-w-6xl px-4 py-8">
          {children}
        </main>
        <footer className="mx-auto max-w-6xl px-4 py-10 text-xs text-zinc-500">
          Static analysis only — package code is never executed. Scores are model output, not verdicts; only human-confirmed detections are
          published.
        </footer>
      </body>
    </html>
  );
}
