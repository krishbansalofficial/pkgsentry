import Link from "next/link";
import { auth, signIn, signOut } from "@/auth";

const LINKS = [
  ["/feed", "Live feed"],
  ["/detections", "Detections"],
  ["/dashboard", "Dashboard"],
  ["/watchlist", "Watchlist"],
] as const;

export async function Nav() {
  const session = await auth();
  const user = session?.user as { login?: string; isAdmin?: boolean } | undefined;
  return (
    <header className="sticky top-0 z-20 border-b border-white/10 bg-zinc-950/80 backdrop-blur">
      <nav className="mx-auto flex max-w-6xl flex-wrap items-center gap-x-6 gap-y-2 px-4 py-3" aria-label="Main">
        <Link href="/" className="font-mono text-sm font-bold tracking-tight text-emerald-400">
          ▲ pkgsentry
        </Link>
        <ul className="flex flex-wrap gap-4 text-sm text-zinc-300">
          {LINKS.map(([href, label]) => (
            <li key={href}>
              <Link href={href} className="hover:text-white">
                {label}
              </Link>
            </li>
          ))}
          {user?.isAdmin && (
            <li>
              <Link href="/review" className="text-amber-300 hover:text-amber-200">
                Review queue
              </Link>
            </li>
          )}
        </ul>
        <div className="ml-auto text-sm">
          {user?.login ? (
            <form
              action={async () => {
                "use server";
                await signOut();
              }}
            >
              <span className="mr-3 text-zinc-400">@{user.login}</span>
              <button className="text-zinc-300 underline-offset-4 hover:underline">Sign out</button>
            </form>
          ) : (
            <form
              action={async () => {
                "use server";
                await signIn("github");
              }}
            >
              <button className="rounded-md bg-white px-3 py-1 font-medium text-zinc-900 hover:bg-zinc-200">Sign in with GitHub</button>
            </form>
          )}
        </div>
      </nav>
    </header>
  );
}
