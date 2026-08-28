// Same-origin SSE proxy: browsers subscribe here, so the API itself never needs to be public.
export const dynamic = "force-dynamic";

// Each stream holds one Postgres LISTEN connection in the API; cap them so public visitors can't
// exhaust the pool the worker needs. ponytail: per-process global cap, per-IP limits if abused.
const MAX_STREAMS = Number(process.env.MAX_FEED_STREAMS ?? 50);
let open = 0;

export async function GET(req: Request): Promise<Response> {
  if (open >= MAX_STREAMS) return new Response("too many live viewers, retry soon", { status: 429 });
  open++;
  let released = false;
  const release = () => {
    if (!released) {
      released = true;
      open--;
    }
  };
  req.signal.addEventListener("abort", release);
  const upstream = await fetch(`${process.env.API_URL ?? "http://localhost:8000"}/api/feed/stream`, {
    headers: { accept: "text/event-stream" },
    signal: req.signal, // client disconnect closes the upstream LISTEN too
    cache: "no-store",
  }).catch(() => null);
  if (!upstream?.ok || !upstream.body) {
    release();
    return new Response("feed unavailable", { status: 502 });
  }
  const body = upstream.body.pipeThrough(
    new TransformStream({ flush: release }), // upstream ended on its own
  );
  return new Response(body, {
    headers: {
      "content-type": "text/event-stream",
      "cache-control": "no-cache, no-transform",
      "x-accel-buffering": "no",
    },
  });
}
