import { revalidatePath } from "next/cache";
import { currentUser, signIn } from "@/auth";
import { RiskBadge } from "@/components/risk-badge";
import { apiAuthed } from "@/lib/api";

type Watch = { id: number; ecosystem: string; name: string; created_at: string; latest_score: number | null };

export const metadata = { title: "Watchlist" };
export const dynamic = "force-dynamic";

const NAME_RE = /^(@[a-z0-9][a-z0-9_.-]*\/)?[A-Za-z0-9][A-Za-z0-9_.-]{0,213}$/;

async function add(formData: FormData) {
  "use server";
  const u = await currentUser();
  if (!u?.login) throw new Error("sign in first");
  const ecosystem = String(formData.get("ecosystem"));
  const name = String(formData.get("name") ?? "").trim();
  if (!["npm", "pypi"].includes(ecosystem) || !NAME_RE.test(name)) throw new Error("invalid package name");
  await apiAuthed("/api/watchlists", { login: u.login, email: u.email }, { method: "POST", body: JSON.stringify({ ecosystem, name }) });
  revalidatePath("/watchlist");
}

async function remove(formData: FormData) {
  "use server";
  const u = await currentUser();
  if (!u?.login) throw new Error("sign in first");
  await apiAuthed(`/api/watchlists/${Number(formData.get("id"))}`, { login: u.login }, { method: "DELETE" });
  revalidatePath("/watchlist");
}

export default async function Watchlist() {
  const u = await currentUser();
  if (!u?.login) {
    return (
      <form
        action={async () => {
          "use server";
          await signIn("github", { redirectTo: "/watchlist" });
        }}
      >
        <p className="mb-3 text-zinc-400">Sign in to get an email when a package you depend on publishes a risky release.</p>
        <button className="rounded-md bg-white px-3 py-1.5 font-medium text-zinc-900">Sign in with GitHub</button>
      </form>
    );
  }
  const rows = await apiAuthed<Watch[]>("/api/watchlists", { login: u.login });
  return (
    <section aria-labelledby="wl-h" className="max-w-2xl">
      <h1 id="wl-h" className="text-2xl font-semibold">
        Watchlist
      </h1>
      <p className="mt-1 text-sm text-zinc-400">
        Alerts go to {u.email ?? "your GitHub email"} when a watched package releases a version scoring above the alert threshold.
      </p>
      <form action={add} className="mt-6 flex flex-wrap gap-2">
        <label className="sr-only" htmlFor="eco">
          Ecosystem
        </label>
        <select id="eco" name="ecosystem" className="rounded-md border border-white/15 bg-zinc-900 px-2 py-1.5 text-sm">
          <option value="npm">npm</option>
          <option value="pypi">PyPI</option>
        </select>
        <label className="sr-only" htmlFor="pkg">
          Package name
        </label>
        <input
          id="pkg"
          name="name"
          required
          placeholder="package name"
          className="flex-1 rounded-md border border-white/15 bg-zinc-900 px-2 py-1.5 font-mono text-sm"
        />
        <button className="rounded-md bg-emerald-500 px-3 py-1.5 text-sm font-medium text-zinc-950">Watch</button>
      </form>
      <ul className="mt-6 divide-y divide-white/5 rounded-lg border border-white/10">
        {rows.length === 0 && <li className="p-4 text-sm text-zinc-500">Nothing watched yet.</li>}
        {rows.map((w) => (
          <li key={w.id} className="flex items-center gap-3 px-3 py-2">
            <span className="w-10 font-mono text-xs uppercase text-zinc-500">{w.ecosystem}</span>
            <span className="flex-1 font-mono text-sm">{w.name}</span>
            <RiskBadge score={w.latest_score} />
            <form action={remove}>
              <input type="hidden" name="id" value={w.id} />
              <button className="text-xs text-zinc-400 hover:text-red-300" aria-label={`Stop watching ${w.name}`}>
                remove
              </button>
            </form>
          </li>
        ))}
      </ul>
    </section>
  );
}
