import Link from "next/link";
import { apiGet } from "@/lib/api";
import { ago, packageHref, type Release } from "@/lib/format";

type Detection = Release & { registry_url: string; advisory_url: string | null };

export const metadata = { title: "Detections" };
export const revalidate = 60;

export default async function Detections() {
  const rows = (await apiGet<Detection[]>("/api/detections")) ?? [];
  return (
    <section aria-labelledby="det-h">
      <h1 id="det-h" className="text-2xl font-semibold">
        Confirmed detections
      </h1>
      <p className="mt-1 text-sm text-zinc-400">Releases a human reviewer confirmed as malicious. Draft reports are filed manually.</p>
      <div className="mt-6 overflow-x-auto">
        <table className="w-full text-sm">
          <thead className="text-left text-zinc-400">
            <tr>
              <th className="py-2 pr-4 font-normal">Package</th>
              <th className="py-2 pr-4 font-normal">Why</th>
              <th className="py-2 pr-4 font-normal">Score</th>
              <th className="py-2 pr-4 font-normal">Links</th>
              <th className="py-2 font-normal">Scored</th>
            </tr>
          </thead>
          <tbody>
            {rows.length === 0 && (
              <tr>
                <td colSpan={5} className="py-6 text-zinc-500">
                  No confirmed detections yet.
                </td>
              </tr>
            )}
            {rows.map((r) => (
              <tr key={r.id} className="border-t border-white/5 align-top">
                <td className="py-2 pr-4 font-mono">
                  <span className="mr-2 text-xs uppercase text-zinc-500">{r.ecosystem}</span>
                  <Link href={packageHref(r)} className="hover:underline">
                    {r.name}@{r.version}
                  </Link>
                </td>
                <td className="py-2 pr-4 text-zinc-300">{r.reasons?.[0]?.text ?? "—"}</td>
                <td className="py-2 pr-4 font-mono">{r.score?.toFixed(2)}</td>
                <td className="space-x-3 py-2 pr-4 text-xs">
                  <a href={r.registry_url} className="underline" target="_blank" rel="noopener noreferrer nofollow">
                    registry (removal)
                  </a>
                  {r.advisory_url && (
                    <a href={r.advisory_url} className="text-amber-300 underline" target="_blank" rel="noopener noreferrer">
                      advisory
                    </a>
                  )}
                </td>
                <td className="py-2 text-xs text-zinc-500">{ago(r.scored_at)}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </section>
  );
}
