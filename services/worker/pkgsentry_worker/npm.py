"""npm ingestion: replicate.npmjs.com _changes feed with a persisted numeric sequence."""

import asyncio
import base64
from datetime import UTC, datetime, timedelta
from urllib.parse import quote

import httpx

from pkgsentry_core import db
from pkgsentry_core.log import log

from .http import get_json

CHANGES = "https://replicate.npmjs.com/registry/_changes"
REGISTRY = "https://registry.npmjs.org/"
SEQ_KEY = "npm.seq"
RECENT = timedelta(hours=1)  # a change event = a fresh publish; older versions were seen (or predate us)
MAX_VERSIONS_PER_CHANGE = 3  # spam packages republish hundreds of versions; score only the newest few


def _parse_time(s: str | None) -> datetime | None:
    if not s:
        return None
    return datetime.fromisoformat(s.replace("Z", "+00:00"))


def _integrity_hex(dist: dict) -> str:
    integ = dist.get("integrity") or ""
    if integ.startswith("sha512-"):
        return "sha512:" + base64.b64decode(integ[7:]).hex()
    return "sha1:" + dist["shasum"] if dist.get("shasum") else ""


def _people(v) -> list[str]:
    if not isinstance(v, list):
        return []
    return sorted(
        {(p.get("name") or p.get("email") or "") if isinstance(p, dict) else str(p) for p in v} - {""}
    )


def _repo_url(v) -> str | None:
    if isinstance(v, dict):
        return v.get("url")
    return v if isinstance(v, str) else None


def normalize(doc: dict, version: str) -> dict:
    """Packument + version -> the metadata dict the feature extractors consume."""
    man = doc["versions"][version]
    times = doc.get("time") or {}
    ordered = sorted((v for v in doc["versions"] if v in times), key=lambda v: times[v])
    idx = ordered.index(version) if version in ordered else len(ordered)
    prev = ordered[idx - 1] if idx > 0 else None
    prev_man = doc["versions"].get(prev, {}) if prev else {}
    dist = man.get("dist") or {}
    deps = man.get("dependencies") or {}
    return {
        "description": man.get("description") or doc.get("description") or "",
        "repository": _repo_url(man.get("repository") or doc.get("repository")),
        "homepage": man.get("homepage"),
        "license": man.get("license") if isinstance(man.get("license"), str) else None,
        "author": (man.get("author") or {}).get("name")
        if isinstance(man.get("author"), dict)
        else man.get("author"),
        "maintainers": _people(man.get("maintainers")),
        "prev_maintainers": _people(prev_man.get("maintainers")) if prev else None,
        "publisher": (man.get("_npmUser") or {}).get("name"),
        "n_versions": len(doc["versions"]),
        "version_index": idx,
        "package_created": times.get("created"),
        "this_version_time": times.get(version),
        "prev_version_time": times.get(prev) if prev else None,
        "scripts": {k: v for k, v in (man.get("scripts") or {}).items() if isinstance(v, str)},
        "dependencies": sorted(deps) if isinstance(deps, dict) else [],
        "tarball_url": dist.get("tarball"),
        "hash": _integrity_hex(dist),
        "unpacked_size": dist.get("unpackedSize"),
        "file_count": dist.get("fileCount"),
        "readme_len": len(doc.get("readme") or ""),
        "keywords": man.get("keywords") if isinstance(man.get("keywords"), list) else [],
    }


async def handle_change(client: httpx.AsyncClient, name: str, on_new) -> int:
    doc = await get_json(client, REGISTRY + quote(name, safe="@"))
    if not doc or "versions" not in doc:
        return 0  # unpublished / deleted
    times = doc.get("time") or {}
    cutoff = datetime.now(UTC) - RECENT
    recent = sorted(
        (v for v in doc["versions"] if (t := _parse_time(times.get(v))) and t >= cutoff),
        key=lambda v: times[v],
    )[-MAX_VERSIONS_PER_CHANGE:]
    n = 0
    for v in recent:
        meta = normalize(doc, v)
        rid, new = db.upsert_release("npm", name, v, _parse_time(times.get(v)), meta, meta["tarball_url"])
        if new:
            n += 1
            on_new(rid, "npm", name, v)
    return n


async def poll_forever(client: httpx.AsyncClient, on_new, interval: float = 20, batch: int = 1000) -> None:
    since = db.kv_get(SEQ_KEY)
    if since is None:
        info = await get_json(client, "https://replicate.npmjs.com/registry/") or {}
        since = str(info["update_seq"])  # start at "now"; history comes from the training corpus
        db.kv_set(SEQ_KEY, since)
    sem = asyncio.Semaphore(12)

    async def one(name: str) -> int:
        async with sem:
            try:
                return await handle_change(client, name, on_new)
            except Exception as e:  # one bad packument must not stall the feed
                log.warning("npm.change_failed", name=name, error=str(e))
                return 0

    while True:
        try:
            data = await get_json(client, CHANGES, params={"since": since, "limit": batch}) or {}
            results = data.get("results") or []
            names = list(
                dict.fromkeys(
                    r["id"] for r in results if not r.get("deleted") and not r["id"].startswith("_design")
                )
            )
            new = sum(await asyncio.gather(*(one(n) for n in names)))
            since = str(data.get("last_seq", since))
            db.kv_set(SEQ_KEY, since)
            log.info("npm.poll", changes=len(results), packages=len(names), new_releases=new, seq=since)
            if len(results) >= batch:
                continue  # catching up
        except Exception as e:
            log.error("npm.poll_failed", error=str(e))
        await asyncio.sleep(interval)
