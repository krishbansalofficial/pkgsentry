"""PyPI ingestion: RSS updates + new-packages feeds, then the JSON API per release."""

import asyncio
import random
import re
from datetime import UTC, datetime
from email.utils import parsedate_to_datetime
from urllib.parse import quote

import httpx
from defusedxml import ElementTree as ET

from pkgsentry_core import db
from pkgsentry_core.log import log

from .http import get, get_json

UPDATES = "https://pypi.org/rss/updates.xml"
PACKAGES = "https://pypi.org/rss/packages.xml"
REQ_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]*")


def parse_rss(xml_text: str) -> list[tuple[str, str | None, datetime | None]]:
    """-> [(name, version|None, pubDate)]. updates.xml links /project/<n>/<v>/, packages.xml /project/<n>/."""
    out = []
    root = ET.fromstring(xml_text)
    for item in root.iter("item"):
        link = (item.findtext("link") or "").rstrip("/")
        parts = link.split("/project/", 1)[-1].split("/")
        if not parts or not parts[0]:
            continue
        pub = item.findtext("pubDate")
        out.append(
            (parts[0], parts[1] if len(parts) > 1 else None, parsedate_to_datetime(pub) if pub else None)
        )
    return out


def _pick_file(urls: list[dict]) -> dict | None:
    """Prefer the sdist (carries setup.py, where install-time payloads live), else any wheel."""
    sdists = [u for u in urls if u.get("packagetype") == "sdist"]
    return next(iter(sdists or urls), None)


def normalize(project: dict, version_doc: dict) -> dict:
    info = version_doc["info"]
    version = info["version"]
    releases = project.get("releases") or {}

    def first_upload(v: str) -> str | None:
        files = releases.get(v) or []
        ts = sorted(f["upload_time_iso_8601"] for f in files if f.get("upload_time_iso_8601"))
        return ts[0] if ts else None

    timed = sorted((v for v in releases if first_upload(v)), key=lambda v: first_upload(v) or "")
    idx = timed.index(version) if version in timed else len(timed)
    prev = timed[idx - 1] if idx > 0 else None
    f = _pick_file(version_doc.get("urls") or [])
    urls = info.get("project_urls") or {}
    repo = next(
        (u for k, u in urls.items() if any(s in k.lower() for s in ("source", "repo", "code", "github"))),
        None,
    )
    repo = repo or next((u for u in urls.values() if "github.com" in u or "gitlab.com" in u), None)
    return {
        "description": info.get("summary") or "",
        "repository": repo,
        "homepage": info.get("home_page") or urls.get("Homepage"),
        "license": (info.get("license") or "")[:100] or None,
        "author": info.get("author") or info.get("author_email"),
        "maintainers": sorted({x for x in (info.get("maintainer"), info.get("author")) if x}),
        "prev_maintainers": None,  # PyPI exposes no per-version maintainer history
        "publisher": None,
        "n_versions": len(releases),
        "version_index": idx,
        "package_created": first_upload(timed[0]) if timed else None,
        "this_version_time": first_upload(version),
        "prev_version_time": first_upload(prev) if prev else None,
        "scripts": {},
        "dependencies": sorted(
            {m.group(0).lower() for d in info.get("requires_dist") or [] if (m := REQ_NAME.match(d))}
        ),
        "tarball_url": f["url"] if f else None,
        "hash": "sha256:" + f["digests"]["sha256"] if f else "",
        "unpacked_size": f.get("size") if f else None,
        "file_count": None,
        "readme_len": len(info.get("description") or ""),
        "keywords": (info.get("keywords") or "").replace(",", " ").split()[:20],
        "packagetype": f.get("packagetype") if f else None,
    }


async def handle(client: httpx.AsyncClient, name: str, version: str | None, on_new) -> bool:
    project = await get_json(client, f"https://pypi.org/pypi/{quote(name)}/json")
    if not project:
        return False
    version = version or project["info"]["version"]
    vdoc: dict | None
    if version == project["info"]["version"]:
        vdoc = project
    else:
        vdoc = await get_json(client, f"https://pypi.org/pypi/{quote(name)}/{quote(version)}/json")
        if not vdoc:
            return False
    meta = normalize(project, vdoc)
    canonical = project["info"]["name"]
    published = (
        datetime.fromisoformat(meta["this_version_time"].replace("Z", "+00:00"))
        if meta["this_version_time"]
        else datetime.now(UTC)
    )
    rid, new = db.upsert_release("pypi", canonical, version, published, meta, meta["tarball_url"])
    if new:
        on_new(rid, "pypi", canonical, version)
    return new


async def poll_forever(client: httpx.AsyncClient, on_new) -> None:
    seen: set[tuple[str, str | None]] = set()
    sem = asyncio.Semaphore(8)

    async def one(name: str, version: str | None) -> bool:
        async with sem:
            try:
                return await handle(client, name, version, on_new)
            except Exception as e:
                log.warning("pypi.release_failed", name=name, version=version, error=str(e))
                return False

    while True:
        try:
            items = []
            for feed in (UPDATES, PACKAGES):
                r = await get(client, feed)
                if r is not None:
                    items += parse_rss(r.text)
            todo = [(n, v) for n, v, _ in items if (n, v) not in seen]
            new = sum(await asyncio.gather(*(one(n, v) for n, v in todo)))
            seen.update(todo)
            if len(seen) > 50_000:
                seen = set(todo)
            log.info("pypi.poll", items=len(items), checked=len(todo), new_releases=new)
        except Exception as e:
            log.error("pypi.poll_failed", error=str(e))
        await asyncio.sleep(random.uniform(60, 120))
