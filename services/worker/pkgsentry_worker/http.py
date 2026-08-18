import asyncio
import random

import httpx

from pkgsentry_core.log import log

UA = {"User-Agent": "pkgsentry/0.1 (malware research)"}


async def get(client: httpx.AsyncClient, url: str, *, attempts: int = 6, **kw) -> httpx.Response | None:
    """GET with exponential backoff + full jitter on 429/5xx, honouring Retry-After. 404 -> None."""
    for i in range(attempts):
        r = None
        try:
            r = await client.get(url, **kw)
        except httpx.TransportError as e:
            log.warning("http.transport_error", url=url, error=str(e))
        if r is not None:
            if r.status_code == 404:
                return None
            if r.status_code < 400:
                return r
            if r.status_code not in (429, 500, 502, 503, 504):
                r.raise_for_status()
        retry_after = r.headers.get("retry-after") if r is not None else None
        delay = (
            float(retry_after) if retry_after and retry_after.isdigit() else random.uniform(0, min(60, 2**i))
        )
        log.info("http.backoff", url=url, status=getattr(r, "status_code", None), delay=round(delay, 2))
        await asyncio.sleep(delay)
    raise RuntimeError(f"giving up on {url}")


async def get_json(client: httpx.AsyncClient, url: str, **kw) -> dict | None:
    r = await get(client, url, **kw)
    return None if r is None else r.json()


def client() -> httpx.AsyncClient:
    return httpx.AsyncClient(
        headers=UA, timeout=30, follow_redirects=True, limits=httpx.Limits(max_connections=32)
    )
