// Same-origin SSE proxy: browsers subscribe here, so the API itself never needs to be public.
export const dynamic = "force-dynamic";

export async function GET(req: Request): Promise<Response> {
  const upstream = await fetch(`${process.env.API_URL ?? "http://localhost:8000"}/api/feed/stream`, {
    headers: { accept: "text/event-stream" },
    signal: req.signal, // client disconnect closes the upstream LISTEN too
    cache: "no-store",
  }).catch(() => null);
  if (!upstream?.ok || !upstream.body) return new Response("feed unavailable", { status: 502 });
  return new Response(upstream.body, {
    headers: {
      "content-type": "text/event-stream",
      "cache-control": "no-cache, no-transform",
      "x-accel-buffering": "no",
    },
  });
}
