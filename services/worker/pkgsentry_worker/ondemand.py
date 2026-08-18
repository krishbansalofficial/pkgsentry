"""Queue analysis for dependencies the pollers have not seen (GitHub App PR checks)."""

import asyncio
from urllib.parse import quote

from pkgsentry_core import db

from . import npm, pypi
from .http import client, get_json


async def _one(c, eco: str, name: str, version: str | None, found: list) -> None:
    if eco == "npm":
        doc = await get_json(c, npm.REGISTRY + quote(name, safe="@"))
        if not doc or "versions" not in doc:
            return
        v = version if version in doc["versions"] else (doc.get("dist-tags") or {}).get("latest")
        if not v:
            return
        from datetime import datetime

        meta = npm.normalize(doc, v)
        t = (doc.get("time") or {}).get(v)
        rid, _new = db.upsert_release(
            "npm",
            name,
            v,
            datetime.fromisoformat(t.replace("Z", "+00:00")) if t else None,
            meta,
            meta["tarball_url"],
        )
        found.append((rid, "npm", name, v))
    else:
        await pypi.handle(c, name, version, lambda *a: found.append(a))


def queue_many(deps: list[tuple[str, str, str | None]]) -> int:
    from .tasks import app, enqueue

    async def run() -> list:
        found: list = []
        async with client() as c:
            await asyncio.gather(*(_one(c, e, n, v, found) for e, n, v in deps[:50]), return_exceptions=True)
        return found

    found = asyncio.run(run())
    with app.open():
        for rid, eco, name, v in found:
            enqueue(rid, eco, name, v)
    return len(found)
