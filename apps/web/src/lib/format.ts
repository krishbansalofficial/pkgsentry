export type Release = {
  id: number;
  ecosystem: "npm" | "pypi";
  name: string;
  version: string;
  published_at: string | null;
  discovered_at: string;
  score: number | null;
  scored_at: string | null;
  model_version: string | null;
  reasons: { feature: string; text: string; weight: number | null; context?: boolean }[] | null;
  label: "malicious" | "benign" | null;
};

export function riskLevel(score: number | null | undefined): "unknown" | "low" | "medium" | "high" {
  if (score == null) return "unknown";
  if (score >= 0.8) return "high";
  if (score >= 0.5) return "medium";
  return "low";
}

export function packageHref(r: { ecosystem: string; name: string; version: string }): string {
  return `/package/${r.ecosystem}/${r.name.split("/").map(encodeURIComponent).join("/")}/${encodeURIComponent(r.version)}`;
}

export function registryUrl(eco: string, name: string): string {
  return eco === "npm" ? `https://www.npmjs.com/package/${name}` : `https://pypi.org/project/${name}/`;
}

export function ago(iso: string | null | undefined, now: number = Date.now()): string {
  if (!iso) return "—";
  const s = Math.max(0, Math.round((now - new Date(iso).getTime()) / 1000));
  if (s < 60) return `${s}s ago`;
  if (s < 3600) return `${Math.round(s / 60)}m ago`;
  if (s < 86400) return `${Math.round(s / 3600)}h ago`;
  return `${Math.round(s / 86400)}d ago`;
}

export function fmtNum(n: number | null | undefined, digits = 0): string {
  if (n == null || Number.isNaN(n)) return "—";
  return n.toLocaleString("en-US", { maximumFractionDigits: digits, minimumFractionDigits: digits });
}

export function pct(n: number | null | undefined): string {
  return n == null || Number.isNaN(n) ? "—" : `${(n * 100).toFixed(1)}%`;
}
