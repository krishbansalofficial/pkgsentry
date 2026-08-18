"use client";

import Link from "next/link";
import { useEffect, useMemo, useState } from "react";
import { RiskBadge, LabelBadge } from "@/components/risk-badge";
import { ago, packageHref, type Release } from "@/lib/format";

const RISK = { all: 0, medium: 0.5, high: 0.8 } as const;
const MAX_ROWS = 200;

export function filterReleases(rows: Release[], eco: string, minScore: number): Release[] {
  return rows.filter((r) => (eco === "all" || r.ecosystem === eco) && (r.score ?? 0) >= minScore);
}

export function FeedClient({ initial, apiUrl }: { initial: Release[]; apiUrl: string }) {
  const [rows, setRows] = useState<Release[]>(initial);
  const [eco, setEco] = useState("all");
  const [risk, setRisk] = useState<keyof typeof RISK>("all");
  const [live, setLive] = useState<"connecting" | "live" | "offline">("connecting");
  const [, tick] = useState(0);

  useEffect(() => {
    const es = new EventSource(`${apiUrl}/api/feed/stream`);
    es.onopen = () => setLive("live");
    es.onerror = () => setLive("offline");
    es.addEventListener("scored", (e) => {
      const r = JSON.parse((e as MessageEvent).data) as Release;
      setRows((prev) => [r, ...prev.filter((p) => p.id !== r.id)].slice(0, MAX_ROWS));
    });
    const t = setInterval(() => tick((x) => x + 1), 10_000); // refresh "x ago"
    return () => {
      es.close();
      clearInterval(t);
    };
  }, [apiUrl]);

  const shown = useMemo(() => filterReleases(rows, eco, RISK[risk]), [rows, eco, risk]);

  return (
    <section aria-labelledby="feed-h">
      <div className="mb-4 flex flex-wrap items-end gap-4">
        <h1 id="feed-h" className="text-2xl font-semibold">
          Live feed
        </h1>
        <span className={`text-xs ${live === "live" ? "text-emerald-400" : "text-zinc-500"}`} role="status">
          ● {live}
        </span>
        <label className="ml-auto text-sm">
          <span className="mr-2 text-zinc-400">Ecosystem</span>
          <select value={eco} onChange={(e) => setEco(e.target.value)} className="rounded-md border border-white/15 bg-zinc-900 px-2 py-1">
            <option value="all">all</option>
            <option value="npm">npm</option>
            <option value="pypi">PyPI</option>
          </select>
        </label>
        <label className="text-sm">
          <span className="mr-2 text-zinc-400">Risk</span>
          <select
            value={risk}
            onChange={(e) => setRisk(e.target.value as keyof typeof RISK)}
            className="rounded-md border border-white/15 bg-zinc-900 px-2 py-1"
          >
            <option value="all">all</option>
            <option value="medium">≥ medium</option>
            <option value="high">high only</option>
          </select>
        </label>
      </div>
      <ul className="divide-y divide-white/5 rounded-xl border border-white/10" aria-live="polite" aria-relevant="additions">
        {shown.length === 0 && <li className="p-6 text-sm text-zinc-500">No scored releases match these filters yet.</li>}
        {shown.map((r) => (
          <li key={r.id} className="flex flex-wrap items-center gap-x-4 gap-y-1 px-4 py-3 hover:bg-white/[0.03]">
            <RiskBadge score={r.score} />
            <span className="w-12 font-mono text-xs uppercase text-zinc-500">{r.ecosystem}</span>
            <Link href={packageHref(r)} className="min-w-0 flex-1 truncate font-mono text-sm hover:underline">
              {r.name}
              <span className="text-zinc-500">@{r.version}</span>
            </Link>
            <LabelBadge label={r.label} />
            <span className="hidden max-w-xs truncate text-xs text-zinc-400 md:inline">{r.reasons?.[0]?.text}</span>
            <time className="w-16 text-right text-xs text-zinc-500" dateTime={r.scored_at ?? undefined}>
              {ago(r.scored_at)}
            </time>
          </li>
        ))}
      </ul>
    </section>
  );
}
