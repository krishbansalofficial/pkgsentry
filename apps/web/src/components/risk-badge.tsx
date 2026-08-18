import { riskLevel } from "@/lib/format";

const STYLES = {
  high: "bg-red-500/15 text-red-400 ring-red-500/40",
  medium: "bg-amber-500/15 text-amber-300 ring-amber-500/40",
  low: "bg-emerald-500/10 text-emerald-400 ring-emerald-500/30",
  unknown: "bg-zinc-500/10 text-zinc-400 ring-zinc-500/30",
} as const;

export function RiskBadge({ score }: { score: number | null | undefined }) {
  const level = riskLevel(score);
  return (
    <span
      className={`inline-flex items-center gap-1 rounded-md px-2 py-0.5 font-mono text-xs ring-1 ${STYLES[level]}`}
      aria-label={`risk ${level}${score != null ? `, score ${score.toFixed(2)}` : ""}`}
    >
      {score != null ? score.toFixed(2) : "n/a"}
      <span className="sr-only sm:not-sr-only">· {level}</span>
    </span>
  );
}

export function LabelBadge({ label }: { label: string | null }) {
  if (!label) return null;
  return label === "malicious" ? (
    <span className="rounded-md bg-red-600 px-2 py-0.5 text-xs font-semibold text-white">confirmed malware</span>
  ) : (
    <span className="rounded-md bg-zinc-700 px-2 py-0.5 text-xs text-zinc-200">false alarm</span>
  );
}
