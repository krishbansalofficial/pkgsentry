import { FeedClient } from "@/components/feed-client";
import { apiGet } from "@/lib/api";
import type { Release } from "@/lib/format";

export const metadata = { title: "Live feed" };
export const dynamic = "force-dynamic";

export default async function FeedPage() {
  const initial = (await apiGet<Release[]>("/api/feed?limit=100", 0)) ?? [];
  return <FeedClient initial={initial} apiUrl={process.env.NEXT_PUBLIC_API_URL ?? "http://localhost:8000"} />;
}
