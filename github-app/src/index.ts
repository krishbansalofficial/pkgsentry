// PkgSentry GitHub App: on PRs touching dependency manifests, score new deps and comment.
// Permissions (app.yml): contents read, metadata read, pull requests write (comments only).
import type { Probot, Context } from "probot";
import { addedDeps, isWatched, type Dep } from "./deps.js";
import { MARKER, renderComment, type Scored } from "./comment.js";

const API_URL = process.env.PKGSENTRY_API_URL ?? "http://localhost:8000";
const TOKEN = process.env.PKGSENTRY_API_TOKEN ?? "dev-internal-token";
const PUBLIC_URL = process.env.PKGSENTRY_PUBLIC_URL ?? "http://localhost:3000";
const THRESHOLD = Number(process.env.PKGSENTRY_THRESHOLD ?? "0.5");

type PR = Context<"pull_request">;

async function fileAt(ctx: PR, path: string, ref: string): Promise<string | null> {
  try {
    const r = await ctx.octokit.rest.repos.getContent({ ...ctx.repo(), path, ref });
    const d = r.data as { content?: string; encoding?: string; size?: number };
    if (!d.content || (d.size ?? 0) > 5_000_000) return null;
    return Buffer.from(d.content, (d.encoding as BufferEncoding) ?? "base64").toString("utf8");
  } catch {
    return null; // file absent at this ref
  }
}

export async function scoreDeps(deps: Dep[], login: string, fetchImpl: typeof fetch = fetch): Promise<Scored[]> {
  const r = await fetchImpl(`${API_URL}/api/score`, {
    method: "POST",
    headers: { "Content-Type": "application/json", Authorization: `Bearer ${TOKEN}`, "X-User": `github-app:${login}` },
    body: JSON.stringify({ deps: deps.slice(0, 200) }),
  });
  if (!r.ok) throw new Error(`PkgSentry API ${r.status}`);
  return (await r.json()) as Scored[];
}

export default (app: Probot) => {
  app.on(["pull_request.opened", "pull_request.synchronize", "pull_request.reopened"], async (ctx) => {
    const pr = ctx.payload.pull_request;
    const files = await ctx.octokit.paginate(ctx.octokit.rest.pulls.listFiles, { ...ctx.repo(), pull_number: pr.number, per_page: 100 });
    const touched = files.filter((f) => isWatched(f.filename) && f.status !== "removed");
    if (touched.length === 0) return;

    const deps: Dep[] = [];
    for (const f of touched) {
      const [base, head] = await Promise.all([fileAt(ctx, f.filename, pr.base.sha), fileAt(ctx, f.filename, pr.head.sha)]);
      if (head) deps.push(...addedDeps(f.filename, base, head));
    }
    const unique = [...new Map(deps.map((d) => [`${d.ecosystem}:${d.name}@${d.version}`, d])).values()];
    if (unique.length === 0) return;

    let results: Scored[];
    try {
      results = await scoreDeps(unique, ctx.payload.repository.full_name);
    } catch (e) {
      ctx.log.warn({ err: String(e) }, "pkgsentry scoring failed");
      return;
    }
    const body = renderComment(results, PUBLIC_URL, THRESHOLD);
    if (!body) return;

    // one comment per PR, edited in place on new pushes
    const comments = await ctx.octokit.paginate(ctx.octokit.rest.issues.listComments, { ...ctx.repo(), issue_number: pr.number, per_page: 100 });
    const mine = comments.find((c) => c.body?.includes(MARKER));
    if (mine) await ctx.octokit.rest.issues.updateComment({ ...ctx.repo(), comment_id: mine.id, body });
    else await ctx.octokit.rest.issues.createComment({ ...ctx.repo(), issue_number: pr.number, body });
  });
};
