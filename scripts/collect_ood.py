"""Out-of-distribution positives: OSV MAL records NOT in the Datadog corpus whose artifacts we can still get.

Most malware is removed within hours, so two sources:
  1. registry: recent MAL records whose exact versions are still downloadable (npm security placeholders skipped)
  2. live: releases our own poller captured (tarball in S3) that OSV later marked malicious
Writes data/raw/ood.jsonl (+ ood_fetch.jsonl for the sandbox).
"""

import asyncio
import json
import sys
from pathlib import Path
from urllib.parse import quote

import httpx

from pkgsentry_core import db
from pkgsentry_worker import npm, pypi
from pkgsentry_worker.http import UA, get_json

ROOT = Path("data/raw")


def safe(s: str) -> str:
    import re

    return re.sub(r"[^A-Za-z0-9._-]+", "_", s).strip("._")[:120]


async def registry_rows(days: int) -> list[dict]:
    dd = {
        (r["ecosystem"], r["name"].lower())
        for r in map(json.loads, (ROOT / "datadog.jsonl").read_text().splitlines())
    }
    with db.conn() as c:
        recs = c.execute(
            "SELECT id, ecosystem, name, versions, published_at FROM osv_mal WHERE published_at > now() - make_interval(days => %s)",
            (days,),
        ).fetchall()
    recs = [r for r in recs if (r["ecosystem"], r["name"].lower()) not in dd and r["versions"]]
    print(f"{len(recs)} recent MAL records outside datadog", flush=True)
    sem = asyncio.Semaphore(16)
    out: list[dict] = []
    async with httpx.AsyncClient(headers=UA, timeout=30, follow_redirects=True) as c:

        async def one(r):
            async with sem:
                try:
                    if r["ecosystem"] == "npm":
                        doc = await get_json(c, npm.REGISTRY + quote(r["name"], safe="@"))
                        for v in r["versions"]:
                            if doc and v in (doc.get("versions") or {}) and "security" not in v:
                                m = npm.normalize(doc, v)
                                out.append(
                                    {
                                        "ecosystem": "npm",
                                        "name": r["name"],
                                        "version": v,
                                        "url": m["tarball_url"],
                                        "hash": m["hash"],
                                        "date": r["published_at"].date().isoformat(),
                                        "osv_id": r["id"],
                                        "registry_meta": m,
                                    }
                                )
                                return
                    else:
                        for v in r["versions"]:
                            vdoc = await get_json(
                                c, f"https://pypi.org/pypi/{quote(r['name'])}/{quote(v)}/json"
                            )
                            if vdoc and vdoc.get("urls"):
                                m = pypi.normalize(vdoc, vdoc)
                                out.append(
                                    {
                                        "ecosystem": "pypi",
                                        "name": r["name"],
                                        "version": v,
                                        "url": m["tarball_url"],
                                        "hash": m["hash"],
                                        "date": r["published_at"].date().isoformat(),
                                        "osv_id": r["id"],
                                        "registry_meta": m,
                                    }
                                )
                                return
                except Exception as e:
                    print(f"skip {r['name']}: {e}", flush=True)

        await asyncio.gather(*(one(r) for r in recs))
    return out


def live_rows() -> list[dict]:
    with db.conn() as c:
        return c.execute(
            """SELECT r.id AS release_id, r.ecosystem, r.name, r.version, r.tarball_key, o.id AS osv_id, o.published_at::date::text AS date
               FROM releases r JOIN osv_mal o ON o.ecosystem = r.ecosystem AND lower(o.name) = lower(r.name)
                 AND (r.version = ANY(o.versions) OR cardinality(o.versions) = 0)
               WHERE r.tarball_key IS NOT NULL"""
        ).fetchall()


async def main(days: int) -> None:
    rows = await registry_rows(days)
    fetch, manifest = [], []
    for r in rows:
        stem = f"{safe(r['name'])}-{safe(r['version'])}"
        fetch.append({"url": r["url"], "hash": r["hash"], "out": f"ood_pkgs/{r['ecosystem']}/{stem}.x"})
        manifest.append(
            {
                **r,
                "label": 1,
                "source": "osv-registry",
                "category": "ood",
                "in": f"ood_pkgs/{r['ecosystem']}/{stem}.x",
                "out": f"out/ood/{r['ecosystem']}/{stem}.json.z",
            }
        )
    from pkgsentry_core.config import settings
    from pkgsentry_core.storage import s3

    for r in live_rows():
        stem = f"{safe(r['name'])}-{safe(r['version'])}"
        dest = ROOT / f"ood_pkgs/{r['ecosystem']}/{stem}.x"
        dest.parent.mkdir(parents=True, exist_ok=True)
        s3().download_file(
            settings().s3_bucket, r["tarball_key"], str(dest)
        )  # neutered bytes, never opened on host
        manifest.append(
            {
                **{k: r[k] for k in ("ecosystem", "name", "version", "osv_id", "date")},
                "label": 1,
                "source": "osv-live",
                "category": "ood",
                "in": f"ood_pkgs/{r['ecosystem']}/{stem}.x",
                "out": f"out/ood/{r['ecosystem']}/{stem}.json.z",
            }
        )
    (ROOT / "ood_fetch.jsonl").write_text("\n".join(json.dumps(x) for x in fetch))
    (ROOT / "ood.jsonl").write_text("\n".join(json.dumps(x, default=str) for x in manifest))
    print(f"ood: {len(rows)} from registry, {len(manifest) - len(rows)} from live feed", flush=True)


if __name__ == "__main__":
    if sys.platform == "win32":
        asyncio.set_event_loop_policy(asyncio.WindowsSelectorEventLoopPolicy())
    asyncio.run(main(int(sys.argv[1]) if len(sys.argv) > 1 else 45))
