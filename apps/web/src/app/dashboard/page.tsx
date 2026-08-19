import { DetectionsChart, LatencyChart, PrecisionChart } from "@/components/charts";
import { apiGet } from "@/lib/api";
import { fmtNum, pct } from "@/lib/format";

type Stats = {
  live: Record<string, number | null>;
  per_day: { day: string; scored: number; alerts: number; confirmed: number }[];
  precision_by_week: { week: string; precision: number; reviewed: number }[];
  latency_by_hour: { hour: string; p50: number; p90: number; n: number }[];
  pending: number;
};

export const metadata = { title: "Dashboard" };
export const revalidate = 30;

export default async function Dashboard() {
  const s = await apiGet<Stats>("/api/stats");
  const l = s?.live ?? {};
  const tiles: [string, string][] = [
    ["Releases scored / hour (avg)", fmtNum(l.releases_scored_per_hour_avg)],
    [
      "Ingest → score p50 / p90",
      l.ingest_to_score_seconds_p50 != null ? `${fmtNum(l.ingest_to_score_seconds_p50)}s / ${fmtNum(l.ingest_to_score_seconds_p90)}s` : "—",
    ],
    ["Queue backlog", fmtNum(s?.pending)],
    ["Live alert precision", pct(l.alert_precision)],
    ["OSV MAL since start", fmtNum(l.osv_mal_since_start)],
    ["OSV coverage (flagged)", pct(l.osv_coverage_flagged)],
    [
      "Lead vs OSV p50 / p90",
      l.detection_lead_vs_osv_hours_p50 != null ? `${l.detection_lead_vs_osv_hours_p50}h / ${l.detection_lead_vs_osv_hours_p90}h` : "—",
    ],
    ["Alerts reviewed", fmtNum(l.alerts_reviewed)],
  ];
  return (
    <div className="space-y-8">
      <h1 className="text-2xl font-semibold">Dashboard</h1>
      <section className="grid grid-cols-2 gap-3 md:grid-cols-4" aria-label="Live metrics">
        {tiles.map(([k, v]) => (
          <div key={k} className="rounded-xl border border-white/10 p-3">
            <div className="font-mono text-lg">{v}</div>
            <div className="text-xs text-zinc-400">{k}</div>
          </div>
        ))}
      </section>
      <div className="grid gap-4 lg:grid-cols-2">
        <DetectionsChart data={s?.per_day ?? []} />
        <PrecisionChart data={s?.precision_by_week ?? []} />
        <LatencyChart data={s?.latency_by_hour ?? []} />
      </div>
      <p className="text-xs text-zinc-500">
        Lead vs OSV = OSV publication time minus our first alert, for OSV MAL records published after ingestion started (positive means we
        were earlier).
      </p>
    </div>
  );
}
