// Server-side API client. The internal token never reaches the browser.
import "server-only";

export const API_URL = process.env.API_URL ?? "http://localhost:8000";

export async function apiGet<T>(path: string, revalidate = 15): Promise<T | null> {
  try {
    const r = await fetch(`${API_URL}${path}`, { next: { revalidate } });
    if (!r.ok) return null;
    return (await r.json()) as T;
  } catch {
    return null; // API down: pages render an empty state instead of crashing
  }
}

export async function apiAuthed<T>(path: string, user: { login: string; email?: string | null }, init: RequestInit = {}): Promise<T> {
  const r = await fetch(`${API_URL}${path}`, {
    ...init,
    cache: "no-store",
    headers: {
      "Content-Type": "application/json",
      Authorization: `Bearer ${process.env.API_INTERNAL_TOKEN ?? "dev-internal-token"}`,
      "X-User": user.login,
      ...(user.email ? { "X-User-Email": user.email } : {}),
      ...(init.headers ?? {}),
    },
  });
  if (!r.ok) throw new Error(`API ${r.status}`); // body deliberately not included (may reach error sinks)
  return (r.status === 204 ? null : await r.json()) as T;
}
