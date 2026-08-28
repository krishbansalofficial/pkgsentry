// Same-origin SSE proxy: browsers subscribe here, so the API itself never needs to be public.
export const dynamic = "force-dynamic";

// Each stream holds one Postgres LISTEN connection in the API; cap them so public visitors can't
// exhaust the pool the worker needs. Streams also expire (EventSource reconnects by itself), so a
// slot can never stay held longer than MAX_LIFETIME_MS even if a release path were missed.
const MAX_STREAMS = Number(process.env.MAX_FEED_STREAMS ?? 50);
const MAX_PER_CLIENT = 3;
const MAX_LIFETIME_MS = 10 * 60_000;
let open = 0;
const perClient = new Map<string, number>();

function clientKey(req: Request): string {
  // Web is bound to 127.0.0.1, so outside traffic only arrives via the Cloudflare tunnel, whose edge
  // overwrites cf-connecting-ip (not client-spoofable). x-forwarded-for is client-controlled: ignored.
  // No header = this PC itself (localhost), which shares one key; the global cap still applies.
  return req.headers.get("cf-connecting-ip")?.trim() || "local";
}

export async function GET(req: Request): Promise<Response> {
  const key = clientKey(req);
  if (open >= MAX_STREAMS || (perClient.get(key) ?? 0) >= MAX_PER_CLIENT) {
    return new Response("too many live viewers, retry soon", { status: 429, headers: { "retry-after": "30" } });
  }
  open++;
  perClient.set(key, (perClient.get(key) ?? 0) + 1);
  const lifetime = new AbortController();
  let released = false;
  const release = () => {
    if (released) return;
    released = true;
    clearTimeout(timer);
    lifetime.abort();
    open--;
    const n = (perClient.get(key) ?? 1) - 1;
    if (n > 0) perClient.set(key, n);
    else perClient.delete(key);
  };
  const timer = setTimeout(release, MAX_LIFETIME_MS);
  req.signal.addEventListener("abort", release);

  const upstream = await fetch(`${process.env.API_URL ?? "http://localhost:8000"}/api/feed/stream`, {
    headers: { accept: "text/event-stream" },
    signal: AbortSignal.any([req.signal, lifetime.signal]), // closes the upstream LISTEN too
    cache: "no-store",
  }).catch(() => null);
  if (!upstream?.ok || !upstream.body) {
    release();
    return new Response("feed unavailable", { status: 502 });
  }
  const reader = upstream.body.getReader();
  const body = new ReadableStream<Uint8Array>({
    async pull(ctrl) {
      try {
        const { done, value } = await reader.read();
        if (done) {
          release();
          ctrl.close();
        } else ctrl.enqueue(value);
      } catch (e) {
        release(); // upstream error or lifetime/abort
        ctrl.error(e);
      }
    },
    cancel() {
      release();
      return reader.cancel();
    },
  });
  return new Response(body, {
    headers: {
      "content-type": "text/event-stream",
      "cache-control": "no-cache, no-transform",
      "x-accel-buffering": "no",
    },
  });
}
