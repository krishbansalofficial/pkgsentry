import Link from "next/link";
import { redirect } from "next/navigation";
import { revalidatePath } from "next/cache";
import { currentUser } from "@/auth";
import { RiskBadge } from "@/components/risk-badge";
import { apiAuthed } from "@/lib/api";
import { packageHref, type Release } from "@/lib/format";

export const metadata = { title: "Review queue" };
export const dynamic = "force-dynamic";

async function label(formData: FormData) {
  "use server";
  const u = await currentUser();
  if (!u?.isAdmin || !u.login) throw new Error("admin only");
  const id = Number(formData.get("id"));
  const value = String(formData.get("label"));
  if (!Number.isInteger(id) || !["malicious", "benign"].includes(value)) throw new Error("bad input");
  await apiAuthed(
    `/api/labels/${id}`,
    { login: u.login },
    {
      method: "POST",
      body: JSON.stringify({ label: value, note: String(formData.get("note") ?? "").slice(0, 2000) || null }),
    },
  );
  revalidatePath("/review");
}

export default async function Review() {
  const u = await currentUser();
  if (!u) redirect("/api/auth/signin");
  if (!u.isAdmin || !u.login) return <p className="text-zinc-400">The review queue is limited to admins.</p>;
  const rows = await apiAuthed<Release[]>("/api/review-queue?limit=100", { login: u.login });
  return (
    <section aria-labelledby="rq-h">
      <h1 id="rq-h" className="text-2xl font-semibold">
        Review queue
      </h1>
      <p className="mt-1 text-sm text-zinc-400">Unlabeled alerts, highest score first. Labels feed live precision and the Bluesky bot.</p>
      <ul className="mt-6 space-y-3">
        {rows.length === 0 && <li className="text-sm text-zinc-500">Queue is empty.</li>}
        {rows.map((r) => (
          <li key={r.id} className="rounded-xl border border-white/10 p-4">
            <div className="flex flex-wrap items-center gap-3">
              <RiskBadge score={r.score} />
              <Link href={packageHref(r)} className="font-mono hover:underline">
                {r.ecosystem}:{r.name}@{r.version}
              </Link>
            </div>
            <ul className="mt-2 list-disc pl-5 text-sm text-zinc-300">
              {(r.reasons ?? []).slice(0, 4).map((x, i) => (
                <li key={i}>{x.text}</li>
              ))}
            </ul>
            <form action={label} className="mt-3 flex flex-wrap items-center gap-2">
              <input type="hidden" name="id" value={r.id} />
              <label className="sr-only" htmlFor={`note-${r.id}`}>
                Note
              </label>
              <input
                id={`note-${r.id}`}
                name="note"
                placeholder="note (optional)"
                className="min-w-48 flex-1 rounded-md border border-white/15 bg-zinc-900 px-2 py-1 text-sm"
              />
              <button name="label" value="malicious" className="rounded-md bg-red-600 px-3 py-1 text-sm font-medium hover:bg-red-500">
                Confirm malicious
              </button>
              <button name="label" value="benign" className="rounded-md border border-white/15 px-3 py-1 text-sm hover:bg-white/5">
                False alarm
              </button>
            </form>
          </li>
        ))}
      </ul>
    </section>
  );
}
