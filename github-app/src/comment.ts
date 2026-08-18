export type Scored = {
  ecosystem: string;
  name: string;
  version: string | null;
  known: boolean;
  score: number | null;
  reasons: { text: string }[];
  label: string | null;
  status: string;
};

export const MARKER = "<!-- pkgsentry -->";

function risk(s: Scored, threshold: number): string {
  if (s.label === "malicious") return "🚨 confirmed malware";
  if (s.score == null) return s.known ? "⏳ analyzing" : "⏳ queued";
  if (s.score >= 0.8) return `🔴 high (${s.score.toFixed(2)})`;
  if (s.score >= threshold) return `🟠 medium (${s.score.toFixed(2)})`;
  return `🟢 low (${s.score.toFixed(2)})`;
}

const esc = (s: string) => s.replace(/[|<>`\r\n]/g, (c) => ({ "|": "\\|", "<": "&lt;", ">": "&gt;", "`": "'", "\r": " ", "\n": " " })[c] ?? c);

export function renderComment(results: Scored[], baseUrl: string, threshold = 0.5): string | null {
  if (results.length === 0) return null;
  const risky = results.filter((r) => r.label === "malicious" || (r.score ?? 0) >= threshold);
  const pending = results.filter((r) => r.score == null && r.label == null);
  const sorted = [...results].sort((a, b) => (b.score ?? -1) - (a.score ?? -1));
  const head = risky.length
    ? `**PkgSentry found ${risky.length} risky dependenc${risky.length === 1 ? "y" : "ies"}** in this PR.`
    : `**PkgSentry:** no risky dependencies among ${results.length} added/changed.`;
  const rows = sorted.slice(0, 30).map((r) => {
    const ver = r.version ?? "latest";
    const url = `${baseUrl}/package/${r.ecosystem}/${r.name.split("/").map(encodeURIComponent).join("/")}/${encodeURIComponent(ver)}`;
    const why = r.reasons.slice(0, 2).map((x) => esc(x.text)).join("; ") || "—";
    return `| ${r.ecosystem} | [\`${esc(r.name)}@${esc(ver)}\`](${url}) | ${risk(r, threshold)} | ${why} |`;
  });
  return [
    MARKER,
    head,
    "",
    "| Ecosystem | Package | Risk | Top reasons |",
    "|---|---|---|---|",
    ...rows,
    results.length > 30 ? `\n_…and ${results.length - 30} more._` : "",
    pending.length ? `\n_${pending.length} package(s) are being analyzed; push again or re-run the check to refresh._` : "",
    "",
    "<sub>Static analysis in an isolated sandbox; package code is never executed. Scores are model output, not verdicts.</sub>",
  ].join("\n");
}
