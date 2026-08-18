import Link from "next/link";
import { apiGet } from "@/lib/api";
import { fmtNum, pct } from "@/lib/format";

type Stats = { live: Record<string, number | null>; per_day: { day: string; scored: number; alerts: number; confirmed: number }[] };
type Bench = { summary: Record<string, unknown>; splits: Record<string, Record<string, Record<string, number>>> };

export const revalidate = 30;

const SPLIT_LABEL: Record<string, string> = {
  time: "Time split (train before X, test after)",
  campaign: "Campaign holdout",
  "cross:npm->pypi": "Train npm → test PyPI",
  "cross:pypi->npm": "Train PyPI → test npm",
  ood: "OSV records not in training set",
};

export default async function Home() {
  const [stats, bench] = await Promise.all([apiGet<Stats>("/api/stats"), apiGet<Bench>("/api/benchmarks", 300)]);
  const live = stats?.live ?? {};
  const confirmed = stats?.per_day.reduce((a, d) => a + d.confirmed, 0) ?? null;
  const counters = [
    ["Releases scored", fmtNum(live.releases_scored_total)],
    ["Scored last hour", fmtNum(live.releases_scored_last_hour)],
    ["Median ingest → score", live.ingest_to_score_seconds_p50 != null ? `${fmtNum(live.ingest_to_score_seconds_p50)}s` : "—"],
    ["Confirmed detections (30d)", fmtNum(confirmed)],
  ];
  return (
    <div className="space-y-16">
      <section className="pt-6">
        <p className="font-mono text-xs uppercase tracking-widest text-emerald-400">npm · PyPI · realtime</p>
        <h1 className="mt-3 max-w-3xl text-4xl font-semibold leading-tight sm:text-5xl">
          Catch malicious packages minutes after they are published.
        </h1>
        <p className="mt-4 max-w-2xl text-lg text-zinc-400">
          PkgSentry watches every new npm and PyPI release, unpacks it in a locked-down sandbox, extracts static signals
          (install hooks, exfiltration, obfuscation, typosquats) and scores it with a LightGBM + code-encoder ensemble.
          Nothing is ever executed.
        </p>
        <div className="mt-6 flex gap-3">
          <Link href="/feed" className="rounded-md bg-emerald-500 px-4 py-2 font-medium text-zinc-950 hover:bg-emerald-400">
            Watch the live feed
          </Link>
          <Link href="/dashboard" className="rounded-md border border-white/15 px-4 py-2 hover:bg-white/5">
            Dashboard
          </Link>
        </div>
      </section>

      <section aria-label="Live counters" className="grid grid-cols-2 gap-4 md:grid-cols-4">
        {counters.map(([k, v]) => (
          <div key={k} className="rounded-xl border border-white/10 p-4">
            <div className="font-mono text-2xl">{v}</div>
            <div className="mt-1 text-xs text-zinc-400">{k}</div>
          </div>
        ))}
      </section>

      <section aria-labelledby="bench-h">
        <h2 id="bench-h" className="text-xl font-semibold">
          Benchmarks
        </h2>
        <p className="mt-1 text-sm text-zinc-400">
          PR AUC of the stacked ensemble vs. the best rule baseline. No random splits; full table in docs/BENCHMARKS.md.
        </p>
        {bench ? (
          <div className="mt-4 overflow-x-auto">
            <table className="w-full text-sm">
              <thead className="text-left text-zinc-400">
                <tr>
                  <th className="py-2 pr-4 font-normal">Evaluation</th>
                  <th className="py-2 pr-4 font-normal">Ensemble PR AUC</th>
                  <th className="py-2 pr-4 font-normal">Best baseline</th>
                  <th className="py-2 font-normal">Recall @50 alerts/day</th>
                </tr>
              </thead>
              <tbody className="font-mono">
                {Object.entries(bench.splits).map(([split, rows]) => {
                  const ens = rows["Ensemble (stacked + isotonic)"];
                  const base = Object.entries(rows)
                    .filter(([n]) => /^(A|B\d)/.test(n))
                    .sort((a, b) => (b[1].pr_auc ?? 0) - (a[1].pr_auc ?? 0))[0];
                  return (
                    <tr key={split} className="border-t border-white/5">
                      <td className="py-2 pr-4 font-sans">{SPLIT_LABEL[split] ?? split}</td>
                      <td className="py-2 pr-4 text-emerald-400">{ens?.pr_auc?.toFixed(3)}</td>
                      <td className="py-2 pr-4 text-zinc-400">
                        {base?.[1].pr_auc?.toFixed(3)} <span className="font-sans text-xs">({base?.[0]})</span>
                      </td>
                      <td className="py-2">{pct(ens?.["recall@50/day"])}</td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        ) : (
          <p className="mt-4 text-sm text-zinc-500">Benchmarks appear after the first `make eval`.</p>
        )}
      </section>

      <section className="grid gap-6 md:grid-cols-3" aria-label="How it works">
        {[
          ["Ingest", "npm _changes feed and PyPI RSS are polled continuously; every new version is queued exactly once."],
          ["Sandbox", "Download with network on, analyze with --network none, read-only root, tmpfs, non-root, caps dropped."],
          ["Score & explain", "TreeSHAP reasons + code-model line attributions are stored with every alert for human review."],
        ].map(([t, d]) => (
          <div key={t}>
            <h3 className="font-semibold">{t}</h3>
            <p className="mt-1 text-sm text-zinc-400">{d}</p>
          </div>
        ))}
      </section>
    </div>
  );
}
