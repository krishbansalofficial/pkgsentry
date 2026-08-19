import Link from "next/link";
import { notFound } from "next/navigation";
import { codeToHtml } from "shiki";
import { LabelBadge, RiskBadge } from "@/components/risk-badge";
import { apiGet } from "@/lib/api";
import { ago, packageHref, registryUrl, type Release } from "@/lib/format";

type Snippet = { file: string; line: number; category: string; install: boolean; text: string };
type Detail = Release & {
  status: string;
  error: string | null;
  metadata: Record<string, unknown>;
  features: Record<string, unknown> | null;
  snippets: Snippet[] | null;
  note: string | null;
  osv_ids: string[] | null;
};

export const dynamic = "force-dynamic";

function lang(file: string): string {
  if (/\.(c|m)?js$|\.jsx?$/.test(file)) return "javascript";
  if (/\.ts$/.test(file)) return "typescript";
  if (/\.py$|\.pth$/.test(file)) return "python";
  if (/\.json$/.test(file)) return "json";
  if (/\.(sh|bash)$/.test(file)) return "bash";
  if (/\.ps1$/.test(file)) return "powershell";
  return "text";
}

async function highlight(s: Snippet): Promise<string> {
  // shiki HTML-escapes the source, so attacker-controlled code cannot inject markup
  return codeToHtml(s.text, { lang: lang(s.file), theme: "github-dark-dimmed" });
}

export async function generateMetadata({ params }: { params: Promise<{ eco: string; slug: string[] }> }) {
  const { slug } = await params;
  return { title: decodeURIComponent(slug.slice(0, -1).join("/")) };
}

export default async function PackagePage({ params }: { params: Promise<{ eco: string; slug: string[] }> }) {
  const { eco, slug } = await params;
  if ((eco !== "npm" && eco !== "pypi") || slug.length < 2) notFound();
  const name = slug.slice(0, -1).map(decodeURIComponent).join("/");
  const version = decodeURIComponent(slug[slug.length - 1]);
  const enc = `${eco}/${name.split("/").map(encodeURIComponent).join("/")}`;
  const [d, history] = await Promise.all([
    apiGet<Detail>(`/api/packages/${enc}/${encodeURIComponent(version)}`, 0),
    apiGet<Release[]>(`/api/packages/${enc}/versions`, 30),
  ]);
  if (!d) notFound();
  const snippets = d.snippets ?? [];
  const highlighted = await Promise.all(snippets.slice(0, 12).map(highlight));
  const f = (d.features ?? {}) as Record<string, unknown>;
  const attributions = (f._token_attributions as { line: string; attribution: number }[] | undefined) ?? [];
  const shap = (f._shap as Record<string, number> | undefined) ?? {};
  const meta = d.metadata as Record<string, unknown>;

  return (
    <article className="space-y-10">
      <header className="flex flex-wrap items-start gap-4">
        <div className="min-w-0 flex-1">
          <p className="font-mono text-xs uppercase text-zinc-500">{d.ecosystem}</p>
          <h1 className="break-all font-mono text-2xl font-semibold">
            {d.name}
            <span className="text-zinc-500">@{d.version}</span>
          </h1>
          <p className="mt-1 text-sm text-zinc-400">{String(meta.description ?? "")}</p>
          <p className="mt-2 flex flex-wrap gap-3 text-xs text-zinc-500">
            <span>published {ago(d.published_at)}</span>
            <span>scored {ago(d.scored_at)}</span>
            <span>model {d.model_version ?? "—"}</span>
            <a className="underline" href={registryUrl(d.ecosystem, d.name)} rel="noopener noreferrer nofollow" target="_blank">
              registry
            </a>
            {(d.osv_ids ?? []).slice(0, 3).map((id) => (
              <a
                key={id}
                className="text-amber-300 underline"
                href={`https://osv.dev/vulnerability/${id}`}
                target="_blank"
                rel="noopener noreferrer"
              >
                {id}
              </a>
            ))}
          </p>
        </div>
        <div className="flex flex-col items-end gap-2">
          <div className="scale-125">
            <RiskBadge score={d.score} />
          </div>
          <LabelBadge label={d.label} />
        </div>
      </header>

      {d.status !== "scored" && (
        <p className="rounded-md border border-white/10 p-3 text-sm text-zinc-400">
          Status: {d.status}
          {d.error ? ` — ${d.error}` : ""}
        </p>
      )}

      <section aria-labelledby="reasons-h">
        <h2 id="reasons-h" className="mb-3 text-lg font-semibold">
          Top reasons
        </h2>
        <ul className="space-y-1 text-sm">
          {(d.reasons ?? []).map((r, i) => (
            <li key={i} className="flex gap-3">
              <span className={`mt-1.5 h-1.5 w-1.5 shrink-0 rounded-full ${r.context ? "bg-sky-400" : "bg-red-400"}`} aria-hidden />
              <span>
                {r.text}
                {r.context && <span className="ml-2 text-xs text-sky-300">registry context</span>}
                {r.weight != null && !r.context && <span className="ml-2 font-mono text-xs text-zinc-500">+{r.weight.toFixed(3)}</span>}
              </span>
            </li>
          ))}
          {(d.reasons ?? []).length === 0 && <li className="text-zinc-500">No risk signals.</li>}
        </ul>
      </section>

      <section aria-labelledby="code-h">
        <h2 id="code-h" className="mb-3 text-lg font-semibold">
          Suspicious code
        </h2>
        <p className="mb-3 text-xs text-zinc-500">Extracted statically inside the sandbox. Never executed.</p>
        <div className="space-y-3">
          {snippets.slice(0, 12).map((s, i) => (
            <figure key={i} className="overflow-hidden rounded-lg border border-white/10">
              <figcaption className="flex gap-3 border-b border-white/10 bg-white/[0.03] px-3 py-1.5 font-mono text-xs text-zinc-400">
                <span>
                  {s.file}:{s.line}
                </span>
                <span className="text-red-300">{s.category}</span>
                {s.install && <span className="text-amber-300">install-time</span>}
              </figcaption>
              <div className="overflow-x-auto text-xs [&_pre]:p-3" dangerouslySetInnerHTML={{ __html: highlighted[i] }} />
            </figure>
          ))}
          {snippets.length === 0 && <p className="text-sm text-zinc-500">No suspicious lines extracted.</p>}
        </div>
      </section>

      {attributions.length > 0 && (
        <section aria-labelledby="attr-h">
          <h2 id="attr-h" className="mb-3 text-lg font-semibold">
            Code-model attributions
          </h2>
          <p className="mb-2 text-xs text-zinc-500">Score drop when each line is removed (occlusion).</p>
          <ul className="space-y-1 font-mono text-xs">
            {attributions.map((a, i) => (
              <li key={i} className="flex gap-3">
                <span className="w-14 text-right text-red-300">−{a.attribution.toFixed(3)}</span>
                <code className="truncate text-zinc-300">{a.line}</code>
              </li>
            ))}
          </ul>
        </section>
      )}

      <section className="grid gap-8 md:grid-cols-2">
        <div>
          <h2 className="mb-3 text-lg font-semibold">Metadata</h2>
          <dl className="grid grid-cols-[auto_1fr] gap-x-4 gap-y-1 text-sm">
            {[
              ["Repository", meta.repository],
              ["Author", meta.author],
              ["Maintainers", Array.isArray(meta.maintainers) ? (meta.maintainers as string[]).join(", ") : null],
              ["Versions", meta.n_versions],
              ["Install scripts", meta.scripts && Object.keys(meta.scripts as object).length ? JSON.stringify(meta.scripts) : "none"],
              ["Dependencies", Array.isArray(meta.dependencies) ? (meta.dependencies as string[]).length : null],
            ].map(([k, v]) => (
              <div key={String(k)} className="contents">
                <dt className="text-zinc-500">{String(k)}</dt>
                <dd className="break-all font-mono text-xs leading-5">{v == null || v === "" ? "—" : String(v)}</dd>
              </div>
            ))}
          </dl>
        </div>
        <div>
          <h2 className="mb-3 text-lg font-semibold">Model contributions (SHAP)</h2>
          <ul className="space-y-1 font-mono text-xs">
            {Object.entries(shap)
              .slice(0, 10)
              .map(([k, v]) => (
                <li key={k} className="flex justify-between gap-3">
                  <span className="text-zinc-300">{k}</span>
                  <span className={v > 0 ? "text-red-300" : "text-emerald-300"}>
                    {v > 0 ? "+" : ""}
                    {v.toFixed(3)}
                  </span>
                </li>
              ))}
            {Object.keys(shap).length === 0 && <li className="text-zinc-500">Heuristic score (no trained model loaded).</li>}
          </ul>
        </div>
      </section>

      <section aria-labelledby="hist-h">
        <h2 id="hist-h" className="mb-3 text-lg font-semibold">
          History
        </h2>
        <ul className="divide-y divide-white/5 rounded-lg border border-white/10 text-sm">
          {(history ?? []).map((h) => (
            <li key={h.id} className="flex items-center gap-4 px-3 py-2">
              <RiskBadge score={h.score} />
              <Link
                href={packageHref(h)}
                className={`font-mono ${h.version === d.version ? "text-white" : "text-zinc-400"} hover:underline`}
              >
                {h.version}
              </Link>
              <LabelBadge label={h.label} />
              <span className="ml-auto text-xs text-zinc-500">{ago(h.discovered_at)}</span>
            </li>
          ))}
        </ul>
      </section>
    </article>
  );
}
